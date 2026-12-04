from aws_cdk import (
    Duration,
    Stack,
    Size,
    RemovalPolicy,
    aws_ec2 as ec2,
    aws_batch as batch,
    aws_ecs as ecs,
    aws_events as events,
    aws_events_targets as targets,
    aws_iam as iam,
    aws_s3 as s3,
    aws_dynamodb as dynamodb,
    aws_lambda as lambda_,
    aws_lambda_event_sources as eventsources,
    aws_scheduler as scheduler,
    CfnOutput
)
from aws_solutions_constructs.aws_eventbridge_lambda import EventbridgeToLambda
from aws_cdk.aws_lambda_python_alpha import (
    PythonFunction,
)
from os import path, environ
import re
from constructs import Construct

# Scan image, pinned by digest so a re-pushed tag cannot change what runs.
# This is yingtingaws/screener-scheduler:latest as published on 2024-10-14. Its base
# is not the BASE_IMAGE default in docker/Dockerfile; see docker/README.md for how
# to refresh both pins together.
# Override with the SCREENER_IMAGE environment variable (digest or fixed tag).
DEFAULT_SCREENER_IMAGE = "yingtingaws/screener-scheduler@sha256:8c93f4a62f9829f1b739522c4156e561ce28fc035c6bf5dab63f58087435b6f6"

# Role names the scan job may assume in scanned accounts. They must match the
# RoleName values used in crossAccounts. Override with CROSS_ACCOUNT_ROLE_NAMES
# (comma separated). The defaults are the names this repo itself uses, plus
# OrganizationAccountAccessRole (the scheduler README example and the
# scripts/organizationAccountsInit.py default), so existing setups keep working.
DEFAULT_CROSS_ACCOUNT_ROLE_NAMES = "ServiceScreenerAutomationRole,ServiceScreenerAssumeRole,OrganizationAccountAccessRole"

def screenerImage():
    image = environ.get("SCREENER_IMAGE", "").strip() or DEFAULT_SCREENER_IMAGE
    if "@sha256:" not in image:
        tag = image.rsplit("/", 1)[-1].partition(":")[2]
        if not tag or tag == "latest":
            raise ValueError("SCREENER_IMAGE must be pinned by digest (@sha256:...) or a fixed tag, not latest: " + image)
    return image

def crossAccountRoleArns():
    names = environ.get("CROSS_ACCOUNT_ROLE_NAMES", "").strip() or DEFAULT_CROSS_ACCOUNT_ROLE_NAMES
    arns = []
    for name in names.split(","):
        name = name.strip().strip("/")
        if not name:
            continue
        # IAM role name or path/name; no wildcards
        if not re.fullmatch(r"[\w+=.@/-]{1,512}", name):
            raise ValueError("Invalid role name in CROSS_ACCOUNT_ROLE_NAMES: " + name)
        arns.append("arn:aws:iam::*:role/" + name)
    if not arns:
        raise ValueError("CROSS_ACCOUNT_ROLE_NAMES is empty")
    return arns

class ServiceScreenerAutomationStack(Stack):

    def __init__(self, scope: Construct, construct_id: str, **kwargs) -> None:
        dirname = path.dirname(__file__)
        super().__init__(scope, construct_id, **kwargs)
        bucket_name = environ["BUCKET_NAME"]
        prefix="Screener"

        vpc = ec2.Vpc(self, "VPC",
                    max_azs=2,
                    nat_gateways=0,
                    subnet_configuration=[
                        ec2.SubnetConfiguration(
                            name="Public",
                            subnet_type=ec2.SubnetType.PUBLIC,
                            cidr_mask=24
                        )
                        # ),
                        # ec2.SubnetConfiguration(
                        #     name="Isolated",
                        #     subnet_type=ec2.SubnetType.PRIVATE_ISOLATED,
                        #     cidr_mask=24
                        # )
                    ]
        
        )
        # Server access logs for the results bucket. This bucket does not log
        # itself. Log objects expire after 90 days to bound storage cost.
        access_log_bucket = s3.Bucket(self, "AccessLogBucket",
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.S3_MANAGED,
            enforce_ssl=True,
            object_ownership=s3.ObjectOwnership.BUCKET_OWNER_PREFERRED,
            versioned=True,
            removal_policy=RemovalPolicy.RETAIN,
            lifecycle_rules=[s3.LifecycleRule(
                expiration=Duration.days(90),
                noncurrent_version_expiration=Duration.days(90)
            )]
        )
        #add check for existing bucket
        #S3 Bucket
        bucket = s3.Bucket(self, bucket_name,
            block_public_access=s3.BlockPublicAccess.BLOCK_ALL,
            encryption=s3.BucketEncryption.S3_MANAGED,
            enforce_ssl=True,
            versioned=True,
            removal_policy=RemovalPolicy.RETAIN,
            event_bridge_enabled=True,
            server_access_logs_bucket=access_log_bucket,
            server_access_logs_prefix="access-logs/"
        )
        #Create Batch
        batch_compute_env = batch.FargateComputeEnvironment(self, "ScreenerEnv",
            vpc=vpc,
            spot=True
        )
        # Tags.of(batch_compute_env).add("Application", "Screener")
        job_queue = batch.JobQueue(self, "ScreenerQueue",
            priority=1,
            compute_environments=[batch.OrderedComputeEnvironment(
                compute_environment=batch_compute_env,
                order=1
            )
            ]
        )
        job_role_ = iam.Role(self, "ScreenerJobRole",
            assumed_by=iam.ServicePrincipal("ecs-tasks.amazonaws.com"),
            description="Screener ECS JOB Scheduler Role"
        )
        # docker-entrypoint.sh only uploads results (aws s3 cp)
        job_role_.add_to_policy(iam.PolicyStatement(
            resources=[bucket.bucket_arn+"/*"],
            actions=["s3:PutObject"]
        ))
        # This action has no resource-level permissions
        job_role_.add_to_policy(iam.PolicyStatement(
            resources=["*"],
            actions=["iam:SetSecurityTokenServicePreferences"]
        ))
        job_role_.add_to_policy(iam.PolicyStatement(
            resources=crossAccountRoleArns(),
            actions=["sts:AssumeRole"]
        ))
        job_role_.add_managed_policy(iam.ManagedPolicy.from_aws_managed_policy_name("ReadOnlyAccess"))
        # utils/CfnTrail.py creates (and may delete) an empty "ssv2-" stack
        job_role_.add_to_policy(iam.PolicyStatement(
            resources=["arn:aws:cloudformation:*:"+self.account+":stack/ssv2-*"],
            actions=["cloudformation:CreateStack","cloudformation:DeleteStack"]
        ))
        #Job Definition
        job_defn = batch.EcsJobDefinition(self, "JobDefn",
            container=batch.EcsFargateContainerDefinition(self, "ScreenerContainer",
                image=ecs.ContainerImage.from_registry(screenerImage()),
                memory= Size.mebibytes(4096),
                cpu=2,
                ephemeral_storage_size=Size.gibibytes(30),
                fargate_cpu_architecture=ecs.CpuArchitecture.X86_64,
                fargate_operating_system_family=ecs.OperatingSystemFamily.LINUX,
                job_role=job_role_,
                assign_public_ip=True,
            ),
        )

        eb_role = iam.Role(self, "ScreenerEbRole",
            assumed_by=iam.ServicePrincipal("scheduler.amazonaws.com"),
            description="Screener Eventbridge Scheduler Role"
        )
        eb_role.add_to_policy(iam.PolicyStatement(
            resources=[job_defn.container.execution_role.role_arn],
            actions=["iam:PassRole"]
        ))
        eb_role.add_to_policy(iam.PolicyStatement(
            resources=[
                job_queue.job_queue_arn,
                "arn:aws:batch:"+self.region+":"+self.account+":job-definition/"+job_defn.job_definition_name,
                "arn:aws:batch:"+self.region+":"+self.account+":job-definition/"+job_defn.job_definition_name+":*",
            ],
            actions=["batch:SubmitJob"]
        ))
        #EventBridge Definitions
        cfn_schedule_group = scheduler.CfnScheduleGroup(self, "ScreenerScheduleGroup",
            name="ScreenerScheduleGroup"
        )

        #DynamoDB Table
        table = dynamodb.TableV2(self, "screener-scheduler",
            partition_key=dynamodb.Attribute(
                name="name",
                type=dynamodb.AttributeType.STRING
            ),
            dynamo_stream=dynamodb.StreamViewType.NEW_IMAGE
        )
        #Lambda Update Function
        update_fn = lambda_.Function(self, "ScreenerUpdate",
            runtime=lambda_.Runtime.PYTHON_3_12,
            retry_attempts=1,
            handler="configUpdater.lambda_handler",
            code=lambda_.Code.from_asset(path.join(dirname, "../../lambda/ssv2_configUpdater")),
            timeout=Duration.minutes(5),
            # dead_letter_topic=
            environment={
                "SSV2_S3_BUCKET": bucket.bucket_name,
                "SSV2_SNSARN_PREFIX": prefix,
                "SSV2_REGION": self.region,
                "SSV2_EVENTBRIDGE_ROLES_ARN": eb_role.role_arn,
                "SSV2_JOB_QUEUE": job_queue.job_queue_name,
                "SSV2_JOB_DEF": job_defn.job_definition_name,
                "SSV2_SCHEDULER_NAME": cfn_schedule_group.name
            }
        )
        update_fn.add_event_source(eventsources.DynamoEventSource(table,
            starting_position=lambda_.StartingPosition.LATEST,
            batch_size=1,
            # filters=[lambda_.FilterCriteria.filter({"event_name": lambda_.FilterRule.or_("INSERT", "UPDATE")})],
        ))
        #Update function's role
        # The stream read permissions come from DynamoEventSource; the
        # function never reads the table itself.
        update_role = update_fn.role
        # configUpdater.py: create/update/delete_schedule in the group only
        update_role.add_to_policy(iam.PolicyStatement(
            resources=["arn:aws:scheduler:"+self.region+":"+self.account+":schedule/"+cfn_schedule_group.name+"/ScreenerScheduler-*"],
            actions=["scheduler:CreateSchedule", "scheduler:UpdateSchedule", "scheduler:DeleteSchedule"]
        ))
        # configUpdater.py: manage its own "<prefix>-<config>" topics only
        update_role.add_to_policy(iam.PolicyStatement(
            resources=["arn:aws:sns:"+self.region+":"+self.account+":"+prefix+"-*"],
            actions=["sns:CreateTopic", "sns:DeleteTopic", "sns:ListSubscriptionsByTopic", "sns:Subscribe", "sns:Unsubscribe"]
        ))
        update_role.add_to_policy(iam.PolicyStatement(
            resources=["arn:aws:sns:"+self.region+":"+self.account+":*"],
            actions=["sns:ListTopics"]
        ))
        update_role.add_to_policy(iam.PolicyStatement(
            resources=[eb_role.role_arn],
            actions=["iam:PassRole"]
        ))
        #Findings Function
        # results_fn = PythonFunction(self, "ScreenerResultsProcessor",
        #     entry=path.join(dirname, "../../lambda/ssv2_resultProcesser"),  # required
        #     runtime=lambda_.Runtime.PYTHON_3_12,  # required
        #     index="resultProcesser.py",  # optional, defaults to 'index.py'
        #     handler="lambda_handler",
        #     retry_attempts=1,
        #     timeout=Duration.minutes(5),
        #     environment={
                
        #     }
        # )
        results_fn = lambda_.Function(self, "ScreenerResultsProcessor",
            runtime=lambda_.Runtime.PYTHON_3_12,
            retry_attempts=1,
            handler="resultProcesser.lambda_handler",
            code=lambda_.Code.from_asset(path.join(dirname, "../../lambda/ssv2_resultProcesser")),
            timeout=Duration.minutes(5),
            environment={
                "SSV2_SNSARN_PREFIX": prefix
            }
        )
        event_lambda = EventbridgeToLambda(self, 'eventbridge-lambda',
            existing_lambda_obj=results_fn,
            event_rule_props=events.RuleProps(
                event_pattern=events.EventPattern(
                    source=["aws.s3"],
                    detail_type=["Object Created"],
                    detail= {
                        "bucket": {
                        "name": [bucket.bucket_name]
                        },
                        "object": {
                        "key": [{
                            "wildcard": "*.zip"
                        }]
                        }
                    }
                ),
                
            )

        )
        
        event_lambda.lambda_function.role.add_to_policy(iam.PolicyStatement(
            resources=["arn:aws:sns:"+self.region+":"+self.account+":"+prefix+"*"],
            actions=["sns:Publish"]
        ))
        event_lambda.lambda_function.role.add_to_policy(iam.PolicyStatement(
            resources=["arn:aws:sns:"+self.region+":"+self.account+":*"],
            actions=["sns:ListTopics"]
        ))
        
        event_lambda.lambda_function.role.add_to_policy(iam.PolicyStatement(
            resources=[bucket.bucket_arn, bucket.bucket_arn+"/*"],
            # resultProcesser.py: list_objects_v2 and download_file only
            actions=["s3:GetObject", "s3:ListBucket"]
        ))
        # In your __init__ method, after creating the DynamoDB table:
        CfnOutput(self, "DynamoDBTableName", 
            value=table.table_name,
            description="The name of the DynamoDB table"
        )
        
        ## Comment out, use AWS CLI to generate the first insert instead
        '''
        initial_insert = custom_resources.AwsCustomResource(
            scope=self,
            id='InitialConfigInsert',
            policy=custom_resources.AwsCustomResourcePolicy.from_sdk_calls(resources=[table.table_arn]),
            on_create=self.insert(table),
            resource_type='Custom::MyCustomResource'
        )
        initial_insert.node.add_dependency(cfn_schedule_group)
        initial_insert.node.add_dependency(update_fn)


    def insert(self, table):
            insert_params = {

                "TableName": table.table_name,
                "Item": {
                    "name": {"S": environ["NAME"]},
                    "emails": {"SS": environ["EMAIL_LIST"].split(",")},
                    "services": {"SS": environ["SERVICES"].split(",")},
                    "regions": {"SS": environ["REGIONS"].split(",")},
                    "frequency": {"S": environ["FREQUENCY"]},
                    "crossAccounts": {"S": environ["CROSSACCOUNTS"]}
                }

            }
            return custom_resources.AwsSdkCall(
                action='putItem',
                service='dynamodb',
                parameters=insert_params,
                physical_resource_id=custom_resources.PhysicalResourceId.of(table.table_name+'_insert')
            )
            '''


