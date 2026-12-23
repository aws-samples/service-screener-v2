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
    aws_ecr as ecr,
    aws_codebuild as codebuild,
    aws_logs as logs,
    custom_resources as cr,
    CustomResource,
    CfnOutput,
    Annotations,
    AssetHashType,
    BundlingOptions,
    Fn,
    ILocalBundling,
)
import jsii
import shutil
import sys
from aws_solutions_constructs.aws_eventbridge_lambda import EventbridgeToLambda
from aws_cdk.aws_lambda_python_alpha import (
    PythonFunction,
)
from os import path, environ
import hashlib
import json
import re
# subprocess only runs git with fixed arguments (see _git)
import subprocess  # nosec B404
from constructs import Construct

# By default the stack builds the scan image from this repository's source in
# AWS CodeBuild during cdk deploy (see usecases/scheduler/README.md), at the
# commit SSV2_REF (default: the commit of this checkout) from SSV2_REPO (default:
# this checkout's GitHub origin, else DEFAULT_SOURCE_REPO). Set SCREENER_IMAGE
# (digest or fixed tag) to run a ready-made image instead and skip the build.
DEFAULT_SOURCE_REPO = "https://github.com/aws-samples/service-screener-v2.git"
REPO_ROOT = path.normpath(path.join(path.dirname(__file__), "..", "..", "..", "..", ".."))
# Public GitHub over HTTPS only: no credentials in the URL, no other hosts
GITHUB_HTTPS = re.compile(r"https://github\.com/[\w.-]+/[\w.-]+")
GITHUB_SSH = re.compile(r"git@github\.com:([\w.-]+/[\w.-]+)")

# Role names the scan job may assume in scanned accounts. They must match the
# RoleName values used in crossAccounts. Override with CROSS_ACCOUNT_ROLE_NAMES
# (comma separated). The defaults are the names this repo itself uses, plus
# OrganizationAccountAccessRole (the scheduler README example and the
# scripts/organizationAccountsInit.py default), so existing setups keep working.
DEFAULT_CROSS_ACCOUNT_ROLE_NAMES = "ServiceScreenerAutomationRole,ServiceScreenerAssumeRole,OrganizationAccountAccessRole"

def _git(*args):
    # Fixed git arguments from this file only, no shell; "" when git or the checkout is missing
    try:
        out = subprocess.run(["git", "-C", REPO_ROOT, *args], capture_output=True,  # nosec B603 B607
                             text=True, timeout=30, check=True)
    except (OSError, subprocess.SubprocessError):
        return ""
    return out.stdout.strip()

# Source files only: tests write __pycache__ into the Lambda folders
LAMBDA_EXCLUDE = ["__pycache__", "*.pyc"]

@jsii.implements(ILocalBundling)
class PipLocalBundling:
    """Bundle a Lambda folder at synth time with this Python's pip, no Docker.

    pip downloads Linux wheels for the Lambda's Python version, so it works on
    macOS, Windows and CloudShell alike. shortcut: binary-only wheels for x86_64;
    fine for pure-Python packages such as openpyxl, revisit for C extensions on arm64.
    """

    def __init__(self, source, python_version):
        self.source = source
        self.python_version = python_version

    def try_bundle(self, output_dir, _options):
        shutil.copytree(self.source, output_dir, dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns(*LAMBDA_EXCLUDE))
        cmd = [sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check",
               "-r", path.join(self.source, "requirements.txt"), "--target", output_dir,
               "--platform", "manylinux2014_x86_64", "--implementation", "cp",
               "--python-version", self.python_version, "--only-binary=:all:", "--no-compile"]
        # Fixed arguments, no shell. False makes CDK fall back to Docker bundling.
        return subprocess.run(cmd, check=False).returncode == 0  # nosec B603

def pythonCode(folder, runtime):
    """Lambda code from folder with its requirements.txt installed into the asset."""
    version = runtime.name.removeprefix("python")
    return lambda_.Code.from_asset(folder,
        exclude=LAMBDA_EXCLUDE,
        # Hash the source, not the output: the same commit gives the same asset
        asset_hash_type=AssetHashType.SOURCE,
        bundling=BundlingOptions(
            image=runtime.bundling_image,
            command=["bash", "-c", "pip install -r requirements.txt -t /asset-output && cp -au . /asset-output"],
            local=PipLocalBundling(folder, version),
        ))

def sourceRepo():
    """Public GitHub HTTPS URL CodeBuild clones the source from."""
    repo = environ.get("SSV2_REPO", "").strip()
    if not repo:
        origin = _git("remote", "get-url", "origin")
        ssh = GITHUB_SSH.fullmatch(origin)
        repo = "https://github.com/" + ssh.group(1) if ssh else origin
        if not GITHUB_HTTPS.fullmatch(repo):
            repo = DEFAULT_SOURCE_REPO
    if not GITHUB_HTTPS.fullmatch(repo):
        raise ValueError("SSV2_REPO must be a public https://github.com/<owner>/<repo> URL: " + repo)
    return repo

def sourceRef():
    """Full commit SHA to build. It is also the image tag, so the image is reproducible."""
    ref = environ.get("SSV2_REF", "").strip() or _git("rev-parse", "HEAD")
    if not re.fullmatch(r"[0-9a-f]{40}", ref):
        raise ValueError("SSV2_REF must be a full 40-character commit SHA (default: git rev-parse HEAD of this checkout): " + ref)
    return ref

def screenerImage():
    """SCREENER_IMAGE override, or None to build the image from source."""
    image = environ.get("SCREENER_IMAGE", "").strip()
    if not image:
        return None
    if "@sha256:" not in image:
        tag = image.rsplit("/", 1)[-1].partition(":")[2]
        if not tag or tag == "latest":
            raise ValueError("SCREENER_IMAGE must be pinned by digest (@sha256:...) or a fixed tag, not latest: " + image)
    return image

def extraReadPolicy():
    """The scan's reads that SecurityAudit and ViewOnlyAccess miss, kept in the repo."""
    with open(path.join(REPO_ROOT, "docs", "iam", "ServiceScreenerExtraRead.json")) as f:
        return json.load(f)

SUBNET_ID = re.compile(r"subnet-[0-9a-f]{8,17}")
VPC_ID = re.compile(r"vpc-[0-9a-f]{8,17}")

# Prices: us-east-1, 30-day month, see README "Costs". Keep in step with README, AGENTS.md, deploy.sh.
NAT_COST = ("NAT mode (SSV2_NETWORK=nat) costs about $36/month in us-east-1, 24/7 whatever "
    "the scan schedule: NAT gateway about $32/month, its public IPv4 address about "
    "$3.60/month, plus $0.045 per GB it processes (S3 traffic skips it). Use it only "
    "if VPC Block Public Access needs it. See usecases/scheduler/README.md Costs.")


def natCostConfirmed(node):
    """True if the user accepted the NAT cost: SSV2_CONFIRM_NAT_COST=yes or -c confirmNatCost=true."""
    if environ.get("SSV2_CONFIRM_NAT_COST", "") == "yes":
        return True
    return str(node.try_get_context("confirmNatCost")).lower() == "true"


def networkMode():
    """Where the scan task runs, from SSV2_NETWORK, SUBNET_IDS and VPC_ID.

    Returns ("public", None, None), ("nat", None, None) or ("subnets", vpc_id, [subnet ids]).
    public (default): new VPC, public subnets, no NAT, the task gets a public IP.
    nat: new VPC, private subnets with one NAT gateway, no public IP on the task.
    subnets: the user's own private subnets (SUBNET_IDS + VPC_ID); no VPC or NAT is created.
    """
    mode = environ.get("SSV2_NETWORK", "").strip().lower()
    subnets_raw = environ.get("SUBNET_IDS", "").strip()
    vpc_id = environ.get("VPC_ID", "").strip()
    if mode not in ("", "public", "nat"):
        raise ValueError("SSV2_NETWORK must be public or nat (or unset): " + mode)
    if not subnets_raw:
        if vpc_id:
            raise ValueError("VPC_ID is only used with SUBNET_IDS. Set SUBNET_IDS too, or unset VPC_ID")
        return (mode or "public", None, None)
    if mode:
        raise ValueError("Set either SSV2_NETWORK or SUBNET_IDS, not both")
    subnets = []
    for s in subnets_raw.split(","):
        s = s.strip()
        if not s:
            continue
        if not SUBNET_ID.fullmatch(s):
            raise ValueError("Invalid subnet ID in SUBNET_IDS: " + s)
        if s not in subnets:
            subnets.append(s)
    if not subnets:
        raise ValueError("SUBNET_IDS has no subnet IDs")
    if not VPC_ID.fullmatch(vpc_id):
        raise ValueError("SUBNET_IDS needs VPC_ID, the vpc-... ID that holds those subnets: " + vpc_id)
    return ("subnets", vpc_id, subnets)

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

        vpc, task_subnets, public_ip, network_key = self.network()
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
        # CloudFormation cannot update a Fargate compute environment's subnets in place
        # (Batch rejects it, and the rollback fails the same way). A new ID per network
        # replaces it instead; the job queue moves to the new one.
        batch_compute_env = batch.FargateComputeEnvironment(self, "ScreenerEnv" + network_key,
            vpc=vpc,
            vpc_subnets=task_subnets,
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
        # Scan reads: AWS managed SecurityAudit and ViewOnlyAccess, plus the few
        # reads they miss (docs/iam/ServiceScreenerExtraRead.json)
        job_role_.add_managed_policy(iam.ManagedPolicy.from_aws_managed_policy_name("SecurityAudit"))
        job_role_.add_managed_policy(iam.ManagedPolicy.from_aws_managed_policy_name("job-function/ViewOnlyAccess"))
        job_role_.add_managed_policy(iam.ManagedPolicy(self, "ScreenerExtraRead",
            description="Service Screener read-only calls not in SecurityAudit or ViewOnlyAccess",
            document=iam.PolicyDocument.from_json(extraReadPolicy())
        ))
        # utils/CfnTrail.py creates (and may delete) an empty "ssv2-" stack
        job_role_.add_to_policy(iam.PolicyStatement(
            resources=["arn:aws:cloudformation:*:"+self.account+":stack/ssv2-*"],
            actions=["cloudformation:CreateStack","cloudformation:DeleteStack"]
        ))
        image_override = screenerImage()
        if image_override:
            container_image, image_build = ecs.ContainerImage.from_registry(image_override), None
            image_uri = image_override
        else:
            container_image, image_build, image_uri = self.imageFromSource(dirname)
        #Job Definition
        job_defn = batch.EcsJobDefinition(self, "JobDefn",
            container=batch.EcsFargateContainerDefinition(self, "ScreenerContainer",
                image=container_image,
                memory= Size.mebibytes(4096),
                cpu=2,
                ephemeral_storage_size=Size.gibibytes(30),
                fargate_cpu_architecture=ecs.CpuArchitecture.X86_64,
                fargate_operating_system_family=ecs.OperatingSystemFamily.LINUX,
                job_role=job_role_,
                assign_public_ip=public_ip,
            ),
        )
        if image_build:
            # Point the job at the new tag only after the image is in ECR
            job_defn.node.add_dependency(image_build)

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
            runtime=lambda_.Runtime.PYTHON_3_13,
            retry_attempts=1,
            handler="configUpdater.lambda_handler",
            code=lambda_.Code.from_asset(path.join(dirname, "../../lambda/ssv2_configUpdater")),
            timeout=Duration.minutes(5),
            log_group=self.functionLogs("ScreenerUpdate"),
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
        #     runtime=lambda_.Runtime.PYTHON_3_13,  # required
        #     index="resultProcesser.py",  # optional, defaults to 'index.py'
        #     handler="lambda_handler",
        #     retry_attempts=1,
        #     timeout=Duration.minutes(5),
        #     environment={
                
        #     }
        # )
        results_runtime = lambda_.Runtime.PYTHON_3_13
        results_fn = lambda_.Function(self, "ScreenerResultsProcessor",
            runtime=results_runtime,
            retry_attempts=1,
            handler="resultProcesser.lambda_handler",
            # openpyxl from requirements.txt is installed into the asset at synth time
            code=pythonCode(path.normpath(path.join(dirname, "../../lambda/ssv2_resultProcesser")), results_runtime),
            timeout=Duration.minutes(5),
            log_group=self.functionLogs("ScreenerResultsProcessor"),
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
        CfnOutput(self, "ScreenerImage",
            value=image_uri,
            description="The scan image the Batch job runs"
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

    def functionLogs(self, name):
        """A stack-owned log group for a Lambda function: kept 30 days, deleted with the stack.

        Without it Lambda creates /aws/lambda/<function> itself, which never expires and
        stays behind after the stack is deleted.
        """
        return logs.LogGroup(self, name + "Logs",
            retention=logs.RetentionDays.ONE_MONTH,
            removal_policy=RemovalPolicy.DESTROY
        )

    def network(self):
        """VPC, task subnets, whether the task gets a public IP, and a key naming this network.

        The key is "" for the default public mode (so deployed stacks keep their compute
        environment), "Nat", or "Subnets" plus a hash of VPC_ID and SUBNET_IDS.
        """
        mode, vpc_id, subnet_ids = networkMode()
        if mode == "subnets":
            # The user's subnets must reach AWS APIs (NAT, Transit Gateway or endpoints)
            vpc = ec2.Vpc.from_vpc_attributes(self, "VPC", vpc_id=vpc_id,
                availability_zones=[Fn.select(0, Fn.get_azs())])
            subnets = [ec2.Subnet.from_subnet_id(self, "TaskSubnet" + str(i), s)
                       for i, s in enumerate(subnet_ids)]
            key = "Subnets" + hashlib.sha256(",".join([vpc_id] + subnet_ids).encode()).hexdigest()[:8]
            return vpc, ec2.SubnetSelection(subnets=subnets), False, key
        public = ec2.SubnetConfiguration(name="Public", subnet_type=ec2.SubnetType.PUBLIC, cidr_mask=24)
        if mode == "public":
            # Fails under VPC Block Public Access: the task cannot reach ECR (see README)
            vpc = ec2.Vpc(self, "VPC", max_azs=2, nat_gateways=0, subnet_configuration=[public])
            return vpc, ec2.SubnetSelection(subnet_type=ec2.SubnetType.PUBLIC), True, ""
        # The NAT gateway is created here by cdk deploy (deploy.sh runs later), so the user
        # confirms the cost here. An error annotation, not an exception: the CDK CLI stops
        # synth, deploy and diff on error annotations, but stack deletion does not check them,
        # so removing the stack (which stops the charge) is never blocked by this gate.
        if not natCostConfirmed(self.node):
            Annotations.of(self).add_error(NAT_COST + " To accept this cost, set "
                "SSV2_CONFIRM_NAT_COST=yes or pass -c confirmNatCost=true to cdk synth / cdk "
                "deploy. To avoid it, unset SSV2_NETWORK (default public mode) or use "
                "SUBNET_IDS. Deleting the stack needs neither.")
        else:
            Annotations.of(self).add_warning_v2("ssv2:natCost", NAT_COST)
        # nat: the public subnets ("Public" keeps their CIDRs, so a public stack updates in place)
        # only hold the NAT gateway. One NAT, not one per AZ: a scan can wait for a retry.
        vpc = ec2.Vpc(self, "VPC", max_azs=2, nat_gateways=1, subnet_configuration=[
            public,
            ec2.SubnetConfiguration(name="Private", subnet_type=ec2.SubnetType.PRIVATE_WITH_EGRESS, cidr_mask=24),
        ])
        private = ec2.SubnetSelection(subnet_type=ec2.SubnetType.PRIVATE_WITH_EGRESS)
        # Free; S3 traffic (results upload, scan reads) skips the NAT data charge
        vpc.add_gateway_endpoint("S3Endpoint", service=ec2.GatewayVpcEndpointAwsService.S3, subnets=[private])
        return vpc, private, False, "Nat"

    def imageFromSource(self, dirname):
        """Build the scan image from public GitHub source in CodeBuild, into a private ECR repo.

        The build runs during cdk deploy and the deploy waits for it. The image tag is the
        commit SHA, so a redeploy at the same commit skips the build, and a new commit
        (git pull, then cdk deploy) builds a new image and moves the job to it.
        """
        repo_url, ref = sourceRepo(), sourceRef()
        image_repo = ecr.Repository(self, "ScreenerImageRepo",
            image_scan_on_push=True,
            image_tag_mutability=ecr.TagMutability.IMMUTABLE,
            encryption=ecr.RepositoryEncryption.AES_256,
            lifecycle_rules=[ecr.LifecycleRule(
                description="Keep the 10 newest images",
                max_image_count=10
            )]
        )
        build_logs = logs.LogGroup(self, "ScreenerImageBuildLogs",
            retention=logs.RetentionDays.ONE_MONTH,
            removal_policy=RemovalPolicy.DESTROY
        )
        script = "\n".join([
            'set -euo pipefail',
            'if aws ecr describe-images --repository-name "$IMAGE_REPO_NAME" --image-ids imageTag="$IMAGE_TAG" > /dev/null 2>&1; then',
            '  echo "Image $IMAGE_TAG is already in ECR. Nothing to build."',
            'else',
            '  git clone --quiet --filter=blob:none --no-checkout "$SSV2_REPO" src',
            '  git -C src checkout --quiet --detach "$SSV2_REF"',
            '  test "$(git -C src rev-parse HEAD)" = "$SSV2_REF"',
            '  if [ ! -f src/usecases/scheduler/docker/Dockerfile.dockerignore ]; then',
            '    echo "Commit $SSV2_REF is older than building the scheduler image from source. Use a newer SSV2_REF."; exit 1',
            '  fi',
            '  aws ecr get-login-password | docker login --username AWS --password-stdin "${IMAGE_REPO_URI%%/*}"',
            '  DOCKER_BUILDKIT=1 docker build -f src/usecases/scheduler/docker/Dockerfile -t "$IMAGE_REPO_URI:$IMAGE_TAG" src',
            '  docker push "$IMAGE_REPO_URI:$IMAGE_TAG"',
            'fi',
        ])
        project = codebuild.Project(self, "ScreenerImageBuild",
            description="Builds the Service Screener scan image from public GitHub source",
            environment=codebuild.BuildEnvironment(
                build_image=codebuild.LinuxBuildImage.STANDARD_7_0,
                compute_type=codebuild.ComputeType.SMALL,
                # docker build needs a privileged build container
                privileged=True
            ),
            environment_variables={
                "SSV2_REPO": codebuild.BuildEnvironmentVariable(value=repo_url),
                "SSV2_REF": codebuild.BuildEnvironmentVariable(value=ref),
                "IMAGE_REPO_NAME": codebuild.BuildEnvironmentVariable(value=image_repo.repository_name),
                "IMAGE_REPO_URI": codebuild.BuildEnvironmentVariable(value=image_repo.repository_uri),
                "IMAGE_TAG": codebuild.BuildEnvironmentVariable(value=ref),
            },
            build_spec=codebuild.BuildSpec.from_object({
                "version": "0.2",
                "env": {"shell": "bash"},
                "phases": {"build": {"commands": [script]}}
            }),
            timeout=Duration.minutes(30),
            logging=codebuild.LoggingOptions(
                cloud_watch=codebuild.CloudWatchLoggingOptions(log_group=build_logs)
            )
        )
        # Push and pull this repository only (plus ecr:GetAuthorizationToken, which has
        # no resource-level permissions), and look up whether the tag already exists
        image_repo.grant_pull_push(project)
        image_repo.grant(project, "ecr:DescribeImages")

        builder_code = lambda_.Code.from_asset(path.join(dirname, "../../lambda/ssv2_imageBuilder"))
        start_fn = lambda_.Function(self, "ScreenerImageBuildStart",
            runtime=lambda_.Runtime.PYTHON_3_13,
            handler="imageBuilder.on_event",
            code=builder_code,
            timeout=Duration.minutes(1),
            log_group=self.functionLogs("ScreenerImageBuildStart")
        )
        start_fn.add_to_role_policy(iam.PolicyStatement(
            resources=[project.project_arn],
            actions=["codebuild:StartBuild"]
        ))
        check_fn = lambda_.Function(self, "ScreenerImageBuildCheck",
            runtime=lambda_.Runtime.PYTHON_3_13,
            handler="imageBuilder.is_complete",
            code=builder_code,
            timeout=Duration.minutes(1),
            log_group=self.functionLogs("ScreenerImageBuildCheck")
        )
        check_fn.add_to_role_policy(iam.PolicyStatement(
            resources=[project.project_arn],
            actions=["codebuild:BatchGetBuilds"]
        ))
        provider = cr.Provider(self, "ScreenerImageBuildProvider",
            on_event_handler=start_fn,
            is_complete_handler=check_fn,
            query_interval=Duration.seconds(30),
            total_timeout=Duration.minutes(45),
            # The provider's own framework functions log here
            log_group=self.functionLogs("ScreenerImageBuildProvider")
        )
        # A new SSV2_REF or SSV2_REPO changes these properties and starts a new build
        build = CustomResource(self, "ScreenerImageBuildRun",
            service_token=provider.service_token,
            properties={
                "ProjectName": project.project_name,
                "ImageTag": ref,
                "SourceRepo": repo_url,
            }
        )
        return ecs.ContainerImage.from_ecr_repository(image_repo, ref), build, image_repo.repository_uri_for_tag(ref)
