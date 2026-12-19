import json
import os
import re
import sys
from datetime import datetime, timedelta, timezone, date

import botocore
import botocore.session
import boto3

from utils.Config import Config
from utils.Policy import Policy
from services.Evaluator import Evaluator
import constants as _C

class LambdaCommon(Evaluator):
    RUNTIME_PREFIX = [
        'nodejs',
        'python',
        'java',
        'dotnetcore',
        'dotnet',
        'go',
        'ruby'
    ]

    CUSTOM_RUNTIME_PREFIX = [
        'provided'
    ]

    # lambdaDeprecatedRuntime: runtime identifier -> deprecation date (YYYY-MM-DD),
    # from https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html
    # ("Deprecated runtimes" / "Upcoming runtime deprecations"). Maintain this table
    # when AWS publishes new dates. A runtime is flagged only once its deprecation
    # date is in the past; published future dates are listed so they flag
    # automatically once reached. Dates as published on the AWS runtimes page
    # (re-checked 2026-12-04: added nodejs26.x and python3.15; first checked
    # 2026-11-20 against "Supported runtimes" on lambda-runtimes.html
    # and the deprecated-runtimes table on runtime-support-policy.html; AL2-based
    # runtimes do not share one date: provided.al2 2026-07-31, python3.10
    # 2026-10-31, java8.al2/java11/java17/python3.11 2027-06-30).
    # Container-only runtimes (dotnet5.0, dotnet9) are not listed: container image
    # functions return no Runtime and are reported separately.
    DEPRECATED_RUNTIMES = {
        'nodejs': '2016-08-30',
        'nodejs4.3': '2020-03-05',
        'nodejs4.3-edge': '2020-03-05',
        'nodejs6.10': '2019-08-12',
        'nodejs8.10': '2020-03-06',
        'nodejs10.x': '2021-07-30',
        'nodejs12.x': '2023-03-31',
        'nodejs14.x': '2023-12-04',
        'nodejs16.x': '2024-06-12',
        'nodejs18.x': '2025-09-01',
        'nodejs20.x': '2026-04-30',
        'nodejs22.x': '2027-05-30',
        'nodejs24.x': '2028-04-30',
        'nodejs26.x': '2029-04-30',
        'python2.7': '2021-07-15',
        'python3.6': '2022-07-18',
        'python3.7': '2023-12-04',
        'python3.8': '2024-10-14',
        'python3.9': '2025-12-15',
        'python3.10': '2026-10-31',
        'python3.11': '2027-06-30',
        'python3.12': '2028-10-31',
        'python3.13': '2029-06-30',
        'python3.14': '2029-06-30',
        'python3.15': '2029-06-30',
        'ruby2.5': '2021-07-30',
        'ruby2.7': '2023-12-07',
        'ruby3.2': '2026-03-31',
        'ruby3.3': '2027-03-31',
        'ruby3.4': '2028-03-31',
        'ruby4.0': '2029-03-31',
        'java8': '2024-01-08',
        'java8.al2': '2027-06-30',
        'java11': '2027-06-30',
        'java17': '2027-06-30',
        'java8.al2023': '2029-06-30',
        'java11.al2023': '2029-06-30',
        'java17.al2023': '2029-06-30',
        'java21': '2029-06-30',
        'java25': '2029-06-30',
        'go1.x': '2024-01-08',
        'provided': '2024-01-08',
        'provided.al2': '2026-07-31',
        'provided.al2023': '2029-06-30',
        'dotnetcore1.0': '2019-06-27',
        'dotnetcore2.0': '2019-05-30',
        'dotnetcore2.1': '2022-01-05',
        'dotnetcore3.1': '2023-04-03',
        'dotnet6': '2024-12-20',
        'dotnet7': '2024-05-14',
        'dotnet8': '2026-11-10',
        'dotnet10': '2028-11-14',
    }

    # lambdaEnvVarSecrets: same name patterns as ecs.ecsTaskDefinitionNoSecretsInEnvVars
    SECRET_NAME_PATTERNS = [
        re.compile(r'AWS_SECRET_ACCESS_KEY', re.IGNORECASE),
        re.compile(r'AWS_SESSION_TOKEN', re.IGNORECASE),
        re.compile(r'PASSWORD', re.IGNORECASE),
        re.compile(r'PASSWD', re.IGNORECASE),
        re.compile(r'(^|_)SECRET($|_)', re.IGNORECASE),
        re.compile(r'API[_-]?KEY', re.IGNORECASE),
        re.compile(r'PRIVATE[_-]?KEY', re.IGNORECASE),
        re.compile(r'(^|_)TOKEN($|_)', re.IGNORECASE),
        re.compile(r'CREDENTIALS?', re.IGNORECASE),
        re.compile(r'CONNECTION[_-]?STRING', re.IGNORECASE),
        re.compile(r'AUTH[_-]?KEY', re.IGNORECASE),
    ]
    # Names that point at a secret rather than hold it (e.g. DB_PASSWORD_SECRET_ARN)
    SECRET_REFERENCE_NAME_RE = re.compile(
        r'_(ARN|NAME|ID|PATH|PARAM|PARAMETER|PARAMETER_NAME|SSM|REF|URL|URI|ENDPOINT|TTL|TIMEOUT|EXPIRY|EXPIRATION|ENABLED|HEADER)$',
        re.IGNORECASE)
    # Values that reference Secrets Manager / SSM Parameter Store instead of embedding a secret
    SECRET_REFERENCE_VALUE_RE = re.compile(r'^arn:aws[a-z-]*:(secretsmanager|ssm|kms):', re.IGNORECASE)
    # SSM Parameter Store hierarchical path (e.g. /prod/db/password) - a reference, not the secret
    SSM_PATH_VALUE_RE = re.compile(r'^/[A-Za-z0-9_.\-/]+$')
    BENIGN_VALUE_RE = re.compile(r'^(true|false|yes|no|on|off|none|null|enabled|disabled|\d{1,5})$', re.IGNORECASE)
    AWS_ACCESS_KEY_ID_RE = re.compile(r'\b(AKIA|ASIA)[0-9A-Z]{16}\b')
    PEM_PRIVATE_KEY_RE = re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----')
    URL_WITH_PASSWORD_RE = re.compile(r'[a-z][a-z0-9+.-]*://[^/\s:@]*:[^/\s@]+@', re.IGNORECASE)

    CW_HISTORY_DAYS = [30, 7]

    def __init__(self, lambda_, lambda_client, iam_client, role_count, bConfig=None,
                 ec2_client=None, cloudtrail_client=None):
        self.lambda_ = lambda_
        self.function_name = lambda_['FunctionName']
        self.role_count = role_count
        self.lambda_client = lambda_client
        self.iam_client = iam_client
        self.bConfig = bConfig
        self.ec2_client = ec2_client
        self.cloudtrail_client = cloudtrail_client

        self._resourceName = self.function_name

        self.results = {}
        self.init()
    
    # ------------------------------------------------------------------ #
    # Read-once API helpers. Several checks need the same per-function data;
    # IAM role details are shared across functions that reuse a role.
    # ------------------------------------------------------------------ #
    def _codeSigningConfig(self):
        return self._memo(('get_function_code_signing_config', self.function_name),
                          lambda: self.lambda_client.get_function_code_signing_config(FunctionName=self.function_name))

    def _functionConfiguration(self):
        return self._memo(('get_function_configuration', self.function_name),
                          lambda: self.lambda_client.get_function_configuration(FunctionName=self.function_name))

    def _functionConcurrency(self):
        return self._memo(('get_function_concurrency', self.function_name),
                          lambda: self.lambda_client.get_function_concurrency(FunctionName=self.function_name))

    def _eventSourceMappings(self):
        return self._memo(('list_event_source_mappings', self.function_name),
                          lambda: self.lambda_client.list_event_source_mappings(FunctionName=self.function_name))

    def _functionUrlConfigs(self):
        return self._memo(('list_function_url_configs', self.function_name),
                          lambda: self.lambda_client.list_function_url_configs(FunctionName=self.function_name))

    def _iamGetRole(self, role_name):
        return self._sharedMemo(('iam', 'get_role', role_name),
                                lambda: self.iam_client.get_role(RoleName=role_name))

    def _iamListRolePolicies(self, role_name):
        return self._sharedMemo(('iam', 'list_role_policies', role_name),
                                lambda: self.iam_client.list_role_policies(RoleName=role_name))

    def _iamListAttachedRolePolicies(self, role_name):
        return self._sharedMemo(('iam', 'list_attached_role_policies', role_name),
                                lambda: self.iam_client.list_attached_role_policies(RoleName=role_name))

    def _iamGetRolePolicy(self, role_name, policy_name):
        return self._sharedMemo(('iam', 'get_role_policy', role_name, policy_name),
                                lambda: self.iam_client.get_role_policy(RoleName=role_name, PolicyName=policy_name))

    def _sqsGetQueueUrl(self, sqs_client, queue_name):
        region = sqs_client.meta.region_name
        return self._sharedMemo(('sqs', region, 'get_queue_url', queue_name),
                                lambda: sqs_client.get_queue_url(QueueName=queue_name))

    def _sqsVisibilityTimeoutAttrs(self, sqs_client, queue_url):
        region = sqs_client.meta.region_name
        return self._sharedMemo(('sqs', region, 'get_queue_attributes', queue_url, 'VisibilityTimeout'),
                                lambda: sqs_client.get_queue_attributes(QueueUrl=queue_url,
                                                                        AttributeNames=['VisibilityTimeout']))

    @staticmethod
    def get_arn_role_name(arn):
        array = arn.split("/")
        role_name = array[-1]
        return role_name

    def get_invocation_count(self, day):
        cw_client = Config.get('CWClient')

        dimensions = [
            {
                'Name': 'FunctionName',
                'Value': self.function_name
            }
        ]

        results = cw_client.get_metric_statistics(
            Dimensions=dimensions,
            Namespace='AWS/Lambda',
            MetricName='Invocations',
            StartTime=datetime.now(timezone.utc) - timedelta(days=day),
            EndTime=datetime.now(timezone.utc),
            Period=day * 24 * 60 * 60,
            Statistics=['SampleCount']
        )

        if not results['Datapoints']:
            return 0
        else:
            for result in results['Datapoints']:
                return result['SampleCount']

    
    def _check_architectures_is_arm(self):
        if 'arm64' in self.lambda_['Architectures']:
            return
        
        self.results['UseArmArchitecture'] = [-1, ', '.join(self.lambda_['Architectures'])]
    
    def _check_function_url_in_used_and_auth(self):
        try:
            url_config = self._functionUrlConfigs()
            if url_config['FunctionUrlConfigs']:
                self.results['lambdaURLInUsed'] = [-1, "Enabled"]

                for config in url_config['FunctionUrlConfigs']:
                    if config['AuthType'] == 'NONE':
                        self.results['lambdaURLWithoutAuth'] = [-1, config['AuthType']]
                        return

        except botocore.exceptions.ClientError as e:
            print("No permission to access lambda:list_function_url_configs")
        return

    def _check_missing_role(self):
        role_arn = self.lambda_['Role']
        role_name = self.get_arn_role_name(role_arn)

        try:
            role = self._iamGetRole(role_name)
        except botocore.exceptions.ClientError as e:
            if e.response['Error']['Code'] == 'NoSuchEntity':
                self.results['lambdaMissingRole'] = [-1, '']
            else:
                raise e
        return

    def _check_code_signing_disabled(self):
        if self.lambda_['PackageType'] != 'Zip':
            return
        try:
            code_sign = self._codeSigningConfig()
            if not code_sign.get('CodeSigningConfigArn'):
                self.results['lambdaCodeSigningDisabled'] = [-1, 'Disabled']
        except botocore.exceptions.ClientError as e:
            print("No permission to access get_function_code_signing_config")

        return

    def _check_dead_letter_queue_disabled(self):
        config = self._functionConfiguration()

        if not config.get('DeadLetterConfig'):
            self.results['lambdaDeadLetterQueueDisabled'] = [-1, 'Disabled']

        return

    def _check_env_var_default_key(self):
        function_name = self.lambda_['FunctionName']
        if not self.lambda_.get('KMSKeyArn'):
            self.results['lambdaCMKEncryptionDisabled'] = [-1, 'Disabled']
        return

    def _check_enhanced_monitor(self):
        if 'Layers' in self.lambda_:
            layers = self.lambda_['Layers']
            for layer in layers:
                if 'LambdaInsightsExtension' in layer['Arn']:
                    return

        self.results['lambdaEnhancedMonitoringDisabled'] = [-1, 'Disabled']
        return

    def _check_provisioned_concurrency(self):
        concurrency = self._functionConcurrency()

        if not concurrency.get('ReservedConcurrentExecutions'):
            self.results['lambdaReservedConcurrencyDisabled'] = [-1, 'Disabled']

        return

    def _check_tracing_enabled(self):
        if 'TracingConfig' in self.lambda_ and 'Mode' in self.lambda_['TracingConfig'] and self.lambda_['TracingConfig']['Mode'] == 'PassThrough':
            self.results['lambdaTracingDisabled'] = [-1, 'Disabled']

        return

    def _check_role_reused(self):
        if self.role_count[self.lambda_['Role']] > 1:
            self.results['lambdaRoleReused'] = [-1, self.lambda_['Role']]
        return
    
    @staticmethod
    def _runtimeFamilyVersion(runtime, prefix):
        """'python3.9' -> (3, 9); 'nodejs20.x' -> (20,); 'nodejs' -> (0,).
        None when the identifier is not <prefix><digits...>, so 'dotnetcore3.1'
        is not read as a 'dotnet' version. Int tuples, not floats:
        float('3.14') < float('3.9')."""
        m = re.match(re.escape(prefix) + r'(\d+(?:\.\d+)*)?(?:\.x)?(?:-edge)?$', runtime)
        if not m:
            return None
        return tuple(int(p) for p in m.group(1).split('.')) if m.group(1) else (0,)

    @staticmethod
    def _runtimeEnum():
        """Runtime identifiers in this botocore's Lambda model. Read through
        botocore's loader, which handles the gzipped service-2.json.gz that
        current botocore ships (the old path to service-2.json only existed
        after scripts/unzip_botocore_lambda_runtime.py)."""
        enum = Config.get('lambdaRunTimeEnum', False)
        if enum is False:
            try:
                enum = list(botocore.session.get_session().get_service_model('lambda')
                            .shape_for('Runtime').enum or [])
            except Exception as e:
                print(f"Skipped runtime version check: Lambda runtime list unavailable ({e})")
                enum = []
            Config.set('lambdaRunTimeEnum', enum)
        return enum

    def _check_runtime(self):
        ## Container based will skip
        if self.lambda_.get('PackageType') != 'Zip':
            return

        runtime = self.lambda_.get('Runtime') or ''
        if any(runtime.startswith(p) for p in self.CUSTOM_RUNTIME_PREFIX):
            return

        ## First matching prefix wins: 'dotnetcore' is listed before 'dotnet'.
        prefix = next((p for p in self.RUNTIME_PREFIX if runtime.startswith(p)), None)
        # skip java check
        if prefix is None or prefix == 'java':
            return
        current = self._runtimeFamilyVersion(runtime, prefix)
        if current is None:
            return

        for option in self._runtimeEnum():
            newer = self._runtimeFamilyVersion(option, prefix)
            if newer is not None and newer > current:
                self.results['lambdaRuntimeUpdate'] = [-1, runtime]
                return

        return
    
    
    def _check_function_in_used(self):
        for day in self.CW_HISTORY_DAYS:
            cnt = self.get_invocation_count(day)

            if cnt == 0:
                self.results['lambdaNotInUsed' + str(day) + 'Days'] = [-1, '']
                return

        return
    
    def _check_function_public_access(self):
        try:
            results = self.lambda_client.get_policy(
                FunctionName=self.function_name
            )
        except botocore.exceptions.ClientError as e:
            if e.response['Error']['Code'] == 'ResourceNotFoundException':
                return
            else:
                raise e
                
        if results.get('Policy'):
            doc = json.loads(results.get('Policy'))
            pObj = Policy(doc)
            pObj.inspectPrinciple()
            
            if pObj.hasPublicAccess() == True:
                self.results['lambdaPublicAccess'] = [-1, 'Enabled']
            
        return
    
    def _check_sqs_visibility_timeout(self):
        """Check if SQS visibility timeout is at least 6x function timeout"""
        try:
            # Get event source mappings
            mappings = self._eventSourceMappings()
            
            # Get function timeout
            func_config = self._functionConfiguration()
            function_timeout = func_config.get('Timeout', 3)
            
            # Check each SQS event source
            sqs_client = Config.get('SQSClient')
            if not sqs_client:
                bconfig = Config.get('bConfig', None)
                sqs_client = boto3.client('sqs') if not bconfig else boto3.client('sqs', config=bconfig)
                Config.set('SQSClient', sqs_client)
            
            for mapping in mappings.get('EventSourceMappings', []):
                event_source_arn = mapping.get('EventSourceArn', '')
                if ':sqs:' in event_source_arn:
                    # Extract queue name from ARN
                    queue_name = event_source_arn.split(':')[-1]
                    
                    try:
                        # Get queue URL
                        queue_url_response = self._sqsGetQueueUrl(sqs_client, queue_name)
                        queue_url = queue_url_response['QueueUrl']
                        
                        # Get queue attributes
                        attrs = self._sqsVisibilityTimeoutAttrs(sqs_client, queue_url)
                        
                        visibility_timeout = int(attrs['Attributes'].get('VisibilityTimeout', 30))
                        
                        # Check if visibility timeout is at least 6x function timeout
                        if visibility_timeout < (6 * function_timeout):
                            self.results['lambdaSQSVisibilityTimeout'] = [
                                -1, 
                                f"Function timeout: {function_timeout}s, SQS visibility: {visibility_timeout}s"
                            ]
                            return
                    except Exception as e:
                        # Skip if unable to get queue attributes
                        print(f"Unable to check SQS queue {queue_name}: {str(e)}")
                        continue
                        
        except Exception as e:
            print(f"Error checking SQS visibility timeout: {str(e)}")
        
        return
    
    def _check_async_retry_configuration(self):
        """Check if async invocation retry configuration is customized"""
        try:
            config = self.lambda_client.get_function_event_invoke_config(
                FunctionName=self.function_name
            )
            
            # Check if using default values (not customized)
            max_retry = config.get('MaximumRetryAttempts', 2)
            max_age = config.get('MaximumEventAgeInSeconds', 21600)
            
            # If both are defaults, flag as not configured
            if max_retry == 2 and max_age == 21600:
                self.results['lambdaAsyncRetryNotConfigured'] = [-1, 'Using defaults']
                
        except botocore.exceptions.ClientError as e:
            if e.response['Error']['Code'] == 'ResourceNotFoundException':
                # No custom config means using defaults
                self.results['lambdaAsyncRetryNotConfigured'] = [-1, 'Not configured']
            else:
                print(f"Error checking async retry config: {str(e)}")
        
        return
    
    def _check_cloudwatch_alarms(self):
        """Check if CloudWatch alarms are configured for critical metrics"""
        try:
            cw_client = Config.get('CWClient')
            
            # Key metrics to check
            critical_metrics = ['Errors', 'Duration', 'Throttles']
            has_any_alarm = False
            
            for metric in critical_metrics:
                response = cw_client.describe_alarms_for_metric(
                    MetricName=metric,
                    Namespace='AWS/Lambda',
                    Dimensions=[
                        {'Name': 'FunctionName', 'Value': self.function_name}
                    ]
                )
                
                if response.get('MetricAlarms'):
                    has_any_alarm = True
                    break
            
            if not has_any_alarm:
                self.results['lambdaNoCloudWatchAlarms'] = [-1, 'No alarms configured']
                
        except Exception as e:
            print(f"Error checking CloudWatch alarms: {str(e)}")
        
        return
    
    def _check_partial_batch_response(self):
        """Check if partial batch response is enabled for stream sources"""
        try:
            mappings = self._eventSourceMappings()
            
            for mapping in mappings.get('EventSourceMappings', []):
                event_source_arn = mapping.get('EventSourceArn', '')
                
                # Check if source is Kinesis or DynamoDB Streams
                if ':kinesis:' in event_source_arn or ':dynamodb:' in event_source_arn:
                    function_response_types = mapping.get('FunctionResponseTypes', [])
                    
                    if 'ReportBatchItemFailures' not in function_response_types:
                        self.results['lambdaPartialBatchResponseDisabled'] = [
                            -1, 
                            'Stream source without partial batch response'
                        ]
                        return
                        
        except Exception as e:
            print(f"Error checking partial batch response: {str(e)}")
        
        return
    
    def _check_batching_window(self):
        """Check if batching window is configured for stream sources"""
        try:
            mappings = self._eventSourceMappings()
            
            for mapping in mappings.get('EventSourceMappings', []):
                event_source_arn = mapping.get('EventSourceArn', '')
                
                # Check if source is Kinesis or DynamoDB Streams
                if ':kinesis:' in event_source_arn or ':dynamodb:' in event_source_arn:
                    batching_window = mapping.get('MaximumBatchingWindowInSeconds', 0)
                    
                    if batching_window == 0:
                        self.results['lambdaBatchingWindowNotConfigured'] = [
                            -1, 
                            'No batching window configured'
                        ]
                        return
                        
        except Exception as e:
            print(f"Error checking batching window: {str(e)}")
        
        return
    
    def _check_iterator_age_alarm(self):
        """Check if IteratorAge alarms are configured for stream consumers"""
        try:
            mappings = self._eventSourceMappings()
            
            has_stream_source = False
            for mapping in mappings.get('EventSourceMappings', []):
                event_source_arn = mapping.get('EventSourceArn', '')
                
                # Check if source is Kinesis or DynamoDB Streams
                if ':kinesis:' in event_source_arn or ':dynamodb:' in event_source_arn:
                    has_stream_source = True
                    break
            
            if has_stream_source:
                # Check for IteratorAge alarm
                cw_client = Config.get('CWClient')
                response = cw_client.describe_alarms_for_metric(
                    MetricName='IteratorAge',
                    Namespace='AWS/Lambda',
                    Dimensions=[
                        {'Name': 'FunctionName', 'Value': self.function_name}
                    ]
                )
                
                if not response.get('MetricAlarms'):
                    self.results['lambdaNoIteratorAgeAlarm'] = [-1, 'No IteratorAge alarm']
                    
        except Exception as e:
            print(f"Error checking IteratorAge alarm: {str(e)}")
        
        return
    
    def _check_guardduty_lambda_protection(self):
        """Check if GuardDuty Lambda Protection is enabled (account-level check)"""
        try:
            # This is an account-level check, only run once
            if Config.get('GuardDutyLambdaProtectionChecked', False):
                return
            
            Config.set('GuardDutyLambdaProtectionChecked', True)
            
            guardduty_client = Config.get('GuardDutyClient')
            if not guardduty_client:
                guardduty_client = boto3.client('guardduty', config=self.bConfig)
                Config.set('GuardDutyClient', guardduty_client)
            
            # List detectors
            detectors = guardduty_client.list_detectors()
            
            if not detectors.get('DetectorIds'):
                # GuardDuty not enabled
                self.results['lambdaGuardDutyProtectionDisabled'] = [-1, 'GuardDuty not enabled']
                return
            
            # Check if Lambda Protection is enabled
            for detector_id in detectors['DetectorIds']:
                detector = guardduty_client.get_detector(DetectorId=detector_id)
                
                # Check DataSources for Lambda protection
                data_sources = detector.get('DataSources', {})
                lambda_protection = data_sources.get('Lambda', {})
                
                if lambda_protection.get('Status') != 'ENABLED':
                    self.results['lambdaGuardDutyProtectionDisabled'] = [
                        -1, 
                        'Lambda Protection not enabled'
                    ]
                    return
                    
        except botocore.exceptions.ClientError as e:
            if e.response['Error']['Code'] in ['AccessDeniedException', 'UnauthorizedException']:
                print("No permission to check GuardDuty Lambda Protection")
            else:
                print(f"Error checking GuardDuty Lambda Protection: {str(e)}")
        except Exception as e:
            print(f"Error checking GuardDuty Lambda Protection: {str(e)}")
        
        return

    def _check_environment_variables(self):
        """Check if function has environment variables defined"""
        try:
            if 'Environment' not in self.lambda_ or not self.lambda_['Environment'].get('Variables'):
                self.results['lambdaNoEnvironmentVariables'] = [-1, 'No environment variables']
        except Exception as e:
            print(f"Error checking environment variables: {str(e)}")
        
        return
    
    def _check_memory_optimization(self):
        """Check if memory configuration is optimized based on CloudWatch Logs"""
        try:
            # Get configured memory
            configured_memory = self.lambda_.get('MemorySize', 128)
            
            # Get CloudWatch Logs client
            logs_client = Config.get('LogsClient')
            if not logs_client:
                logs_client = boto3.client('logs', config=self.bConfig)
                Config.set('LogsClient', logs_client)
            
            # Query CloudWatch Logs Insights for max memory used
            log_group_name = f"/aws/lambda/{self.function_name}"
            
            # Check if log group exists
            try:
                resp = logs_client.describe_log_groups(logGroupNamePrefix=log_group_name, limit=1)
                if not resp.get('logGroups') or resp['logGroups'][0].get('logGroupName') != log_group_name:
                    return
            except Exception:
                return
            
            # Query for max memory used in last 7 days
            query = f"""
            fields @maxMemoryUsed
            | filter @type = "REPORT"
            | stats max(@maxMemoryUsed) as maxMemory
            """
            
            from datetime import datetime, timedelta, timezone
            start_time = int((datetime.now(timezone.utc) - timedelta(days=7)).timestamp())
            end_time = int(datetime.now(timezone.utc).timestamp())
            
            response = logs_client.start_query(
                logGroupName=log_group_name,
                startTime=start_time,
                endTime=end_time,
                queryString=query
            )
            
            query_id = response['queryId']
            
            # Wait for query to complete (with timeout)
            import time
            max_wait = 10  # seconds
            waited = 0
            while waited < max_wait:
                result = logs_client.get_query_results(queryId=query_id)
                if result['status'] == 'Complete':
                    if result['results'] and len(result['results']) > 0:
                        max_memory_used = None
                        for field in result['results'][0]:
                            if field['field'] == 'maxMemory':
                                max_memory_used = float(field['value'])
                                break
                        
                        if max_memory_used:
                            # Check if over-provisioned (using < 50% of configured)
                            if max_memory_used < (configured_memory * 0.5):
                                self.results['lambdaMemoryNotOptimized'] = [
                                    -1,
                                    f"Configured: {configured_memory}MB, Max used: {int(max_memory_used)}MB (over-provisioned)"
                                ]
                            # Check if under-provisioned (using > 90% of configured)
                            elif max_memory_used > (configured_memory * 0.9):
                                self.results['lambdaMemoryNotOptimized'] = [
                                    -1,
                                    f"Configured: {configured_memory}MB, Max used: {int(max_memory_used)}MB (under-provisioned)"
                                ]
                    break
                elif result['status'] == 'Failed':
                    break
                time.sleep(0.5)
                waited += 0.5
                
        except Exception as e:
            print(f"Error checking memory optimization: {str(e)}")
        
        return
    
    def _check_timeout_optimization(self):
        """Check if timeout configuration matches execution patterns"""
        try:
            # Get configured timeout
            configured_timeout = self.lambda_.get('Timeout', 3)
            
            # Get CloudWatch metrics for Duration
            cw_client = Config.get('CWClient')
            
            from datetime import datetime, timedelta, timezone
            response = cw_client.get_metric_statistics(
                Namespace='AWS/Lambda',
                MetricName='Duration',
                Dimensions=[
                    {'Name': 'FunctionName', 'Value': self.function_name}
                ],
                StartTime=datetime.now(timezone.utc) - timedelta(days=7),
                EndTime=datetime.now(timezone.utc),
                Period=604800,  # 7 days in seconds
                Statistics=['Maximum', 'Average']
            )
            
            if response['Datapoints']:
                datapoint = response['Datapoints'][0]
                max_duration_ms = datapoint.get('Maximum', 0)
                avg_duration_ms = datapoint.get('Average', 0)
                
                max_duration_sec = max_duration_ms / 1000
                configured_timeout_ms = configured_timeout * 1000
                
                # Check if timeout is too close to max duration (>90%)
                if max_duration_ms > (configured_timeout_ms * 0.9):
                    self.results['lambdaTimeoutNotOptimized'] = [
                        -1,
                        f"Timeout: {configured_timeout}s, Max duration: {max_duration_sec:.1f}s (too close)"
                    ]
                # Check if timeout is much higher than needed (<10% usage)
                elif max_duration_ms < (configured_timeout_ms * 0.1) and configured_timeout > 10:
                    self.results['lambdaTimeoutNotOptimized'] = [
                        -1,
                        f"Timeout: {configured_timeout}s, Max duration: {max_duration_sec:.1f}s (over-configured)"
                    ]
                    
        except Exception as e:
            print(f"Error checking timeout optimization: {str(e)}")
        
        return
    
    def _check_role_permissions(self):
        """Check if execution role has overly broad permissions"""
        try:
            role_arn = self.lambda_['Role']
            role_name = self.get_arn_role_name(role_arn)
            
            # Get role policies
            inline_policies = self._iamListRolePolicies(role_name)
            attached_policies = self._iamListAttachedRolePolicies(role_name)
            
            has_wildcard = False
            has_aws_managed = False
            
            # Check inline policies for wildcards
            for policy_name in inline_policies.get('PolicyNames', []):
                policy = self._iamGetRolePolicy(role_name, policy_name)
                policy_doc = policy.get('PolicyDocument', {})
                
                # Check for wildcard actions or resources
                for statement in policy_doc.get('Statement', []):
                    if isinstance(statement, dict):
                        actions = statement.get('Action', [])
                        resources = statement.get('Resource', [])
                        
                        # Convert to list if string
                        if isinstance(actions, str):
                            actions = [actions]
                        if isinstance(resources, str):
                            resources = [resources]
                        
                        # Check for wildcard actions (e.g., "*" or "s3:*")
                        if '*' in actions:
                            has_wildcard = True
                            break
                        for action in actions:
                            if action == '*' or (isinstance(action, str) and action.endswith(':*')):
                                has_wildcard = True
                                break
                        
                        # Check for full wildcard resources (not path wildcards like arn:aws:s3:::bucket/*)
                        if '*' in resources:
                            has_wildcard = True
                            break
                        for resource in resources:
                            if resource == '*':
                                has_wildcard = True
                                break
                
                if has_wildcard:
                    break
            
            # Check for AWS managed policies (often too broad)
            for policy in attached_policies.get('AttachedPolicies', []):
                policy_arn = policy['PolicyArn']
                if policy_arn.startswith('arn:aws:iam::aws:policy/'):
                    # Exclude common Lambda execution policies
                    if 'AWSLambdaBasicExecutionRole' not in policy_arn and \
                       'AWSLambdaVPCAccessExecutionRole' not in policy_arn:
                        has_aws_managed = True
                        break
            
            if has_wildcard or has_aws_managed:
                reason = []
                if has_wildcard:
                    reason.append('wildcard permissions')
                if has_aws_managed:
                    reason.append('AWS managed policies')
                
                self.results['lambdaRoleTooPermissive'] = [
                    -1,
                    f"Role has {', '.join(reason)}"
                ]
                
        except botocore.exceptions.ClientError as e:
            if e.response['Error']['Code'] != 'NoSuchEntity':
                print(f"Error checking role permissions: {str(e)}")
        except Exception as e:
            print(f"Error checking role permissions: {str(e)}")
        
        return
    
    def _check_lambda_quotas(self):
        """Check if Lambda service quotas are being monitored (account-level check)"""
        try:
            # This is an account-level check, only run once
            if Config.get('LambdaQuotasChecked', False):
                return
            
            Config.set('LambdaQuotasChecked', True)
            
            # Get service quotas client
            sq_client = Config.get('ServiceQuotasClient')
            if not sq_client:
                sq_client = boto3.client('service-quotas', config=self.bConfig)
                Config.set('ServiceQuotasClient', sq_client)
            
            # Check concurrent executions quota
            try:
                quota = sq_client.get_service_quota(
                    ServiceCode='lambda',
                    QuotaCode='L-B99A9384'  # Concurrent executions
                )
                
                quota_value = quota['Quota']['Value']
                
                # Get current usage from CloudWatch
                cw_client = Config.get('CWClient')
                from datetime import datetime, timedelta
                
                response = cw_client.get_metric_statistics(
                    Namespace='AWS/Lambda',
                    MetricName='ConcurrentExecutions',
                    StartTime=datetime.now(timezone.utc) - timedelta(days=7),
                    EndTime=datetime.now(timezone.utc),
                    Period=604800,
                    Statistics=['Maximum']
                )
                
                if response['Datapoints']:
                    max_concurrent = response['Datapoints'][0].get('Maximum', 0)
                    usage_percent = (max_concurrent / quota_value) * 100
                    
                    if usage_percent > 80:
                        self.results['lambdaQuotasNotMonitored'] = [
                            -1,
                            f"Concurrent executions at {usage_percent:.1f}% of quota ({int(max_concurrent)}/{int(quota_value)})"
                        ]
                        
            except botocore.exceptions.ClientError as e:
                if e.response['Error']['Code'] == 'NoSuchResourceException':
                    # Quota not found, skip
                    pass
                else:
                    print(f"Error checking Lambda quotas: {str(e)}")
                    
        except Exception as e:
            print(f"Error checking Lambda quotas: {str(e)}")
        
        return
    
    def _check_reserved_concurrency_for_throttling(self):
        """Check if functions with throttling have reserved concurrency"""
        try:
            # Check for throttles in CloudWatch metrics
            cw_client = Config.get('CWClient')
            from datetime import datetime, timedelta, timezone
            
            response = cw_client.get_metric_statistics(
                Namespace='AWS/Lambda',
                MetricName='Throttles',
                Dimensions=[
                    {'Name': 'FunctionName', 'Value': self.function_name}
                ],
                StartTime=datetime.now(timezone.utc) - timedelta(days=7),
                EndTime=datetime.now(timezone.utc),
                Period=604800,
                Statistics=['Sum']
            )
            
            if response['Datapoints']:
                throttle_count = response['Datapoints'][0].get('Sum', 0)
                
                if throttle_count > 0:
                    # Check if reserved concurrency is set
                    concurrency = self._functionConcurrency()
                    
                    if not concurrency.get('ReservedConcurrentExecutions'):
                        self.results['lambdaNoReservedConcurrencyForThrottling'] = [
                            -1,
                            f"Throttled {int(throttle_count)} times in last 7 days"
                        ]
                        
        except Exception as e:
            print(f"Error checking reserved concurrency for throttling: {str(e)}")
        
        return

    # ------------------------------------------------------------------ #
    # WAFS2027 security checks
    # ------------------------------------------------------------------ #
    def _checkLambdaDeprecatedRuntime(self):
        """FAIL when the function runtime has passed its AWS deprecation date."""
        key = 'lambdaDeprecatedRuntime'
        runtime = self.lambda_.get('Runtime')
        if not runtime:
            if self.lambda_.get('PackageType') == 'Image':
                self.results[key] = [0, 'Container image function; runtime is managed in the image']
            else:
                self.results[key] = [0, 'Unable to evaluate (Runtime not returned)']
            return

        deprecated = self.DEPRECATED_RUNTIMES.get(runtime)
        today = datetime.now(timezone.utc).date()
        if deprecated and date.fromisoformat(deprecated) <= today:
            self.results[key] = [-1, f"{runtime} deprecated since {deprecated}"]
        else:
            if deprecated:
                self.results[key] = [1, f"{runtime} is scheduled for deprecation on {deprecated}"]
            else:
                self.results[key] = [1, f"{runtime} has no published deprecation date"]

    def _checkLambdaEnvVarSecrets(self):
        """FAIL when environment variables look like they hold credentials.
        Only variable NAMES are reported - values are never echoed."""
        key = 'lambdaEnvVarSecrets'
        env = self.lambda_.get('Environment') or {}
        variables = env.get('Variables')
        if variables is None and env.get('Error'):
            code = (env.get('Error') or {}).get('ErrorCode') or 'EnvironmentError'
            self.results[key] = [0, f'Unable to evaluate ({code})']
            return
        if not variables:
            self.results[key] = [1, 'No environment variables']
            return

        findings = []
        for name, value in variables.items():
            val = '' if value is None else str(value).strip()
            if not val:
                continue
            # Value-side: unmistakable credential material regardless of name
            if self.AWS_ACCESS_KEY_ID_RE.search(val):
                findings.append(f"{name} (AWS access key ID)")
                continue
            if self.PEM_PRIVATE_KEY_RE.search(val):
                findings.append(f"{name} (PEM private key)")
                continue
            if self.URL_WITH_PASSWORD_RE.search(val):
                findings.append(f"{name} (URL with embedded password)")
                continue
            # Name-side: secret-like name holding a literal (not a reference)
            if name.upper().startswith('AWS_LAMBDA_') or self.SECRET_REFERENCE_NAME_RE.search(name):
                continue
            if (self.SECRET_REFERENCE_VALUE_RE.match(val) or self.SSM_PATH_VALUE_RE.match(val)
                    or self.BENIGN_VALUE_RE.match(val)):
                continue
            if any(p.search(name) for p in self.SECRET_NAME_PATTERNS):
                findings.append(name)

        if findings:
            msg = 'Credential-like environment variable(s): ' + ', '.join(findings[:5])
            if len(findings) > 5:
                msg += f" (+{len(findings) - 5} more)"
            self.results[key] = [-1, msg]
        else:
            self.results[key] = [1, 'No credential-like environment variables detected']

    def _getCodeSigningPolicy(self, cscArn):
        """UntrustedArtifactOnDeployment for a code signing config (cached per ARN)."""
        cache = Config.get('lambdaCscPolicyCache', None)
        if cache is None:
            cache = {}
            Config.set('lambdaCscPolicyCache', cache)
        if cscArn not in cache:
            resp = self.lambda_client.get_code_signing_config(CodeSigningConfigArn=cscArn)
            policies = (resp.get('CodeSigningConfig') or {}).get('CodeSigningPolicies') or {}
            # API default when not specified is Warn
            cache[cscArn] = policies.get('UntrustedArtifactOnDeployment', 'Warn')
        return cache[cscArn]

    def _checkLambdaCodeSigningWarnOnly(self):
        """FAIL when the attached code signing config only warns on untrusted artifacts."""
        key = 'lambdaCodeSigningWarnOnly'
        if self.lambda_.get('PackageType', 'Zip') != 'Zip':
            self.results[key] = [0, 'Code signing not applicable to container image functions']
            return
        try:
            resp = self._codeSigningConfig()
            cscArn = resp.get('CodeSigningConfigArn')
            if not cscArn:
                self.results[key] = [0, 'No code signing config attached (see lambdaCodeSigningDisabled)']
                return
            policy = self._getCodeSigningPolicy(cscArn)
        except botocore.exceptions.ClientError as e:
            self.results[key] = [0, f"Unable to evaluate ({e.response['Error']['Code']})"]
            return

        if policy == 'Warn':
            self.results[key] = [-1, f"UntrustedArtifactOnDeployment=Warn ({cscArn.split(':')[-1]})"]
        else:
            self.results[key] = [1, f"UntrustedArtifactOnDeployment={policy}"]

    # ------------------------------------------------------------------ #
    # Prowler gap checks (lane L6)
    # ------------------------------------------------------------------ #
    ## Layer names AWS publishes from its own accounts (the account id differs
    ## per region, so the name is the only stable marker). A cross-account
    ## layer whose name starts with one of these is reported as INFO, not FAIL,
    ## because lambdaEnhancedMonitoringDisabled itself recommends the
    ## LambdaInsightsExtension layer. A copycat name in a third-party account
    ## would also match; the detail lists every ARN so it can be reviewed.
    AWS_PUBLISHED_LAYER_PREFIXES = (
        'LambdaInsightsExtension',
        'AWS-Parameters-and-Secrets-Lambda-Extension',
        'AWS-AppConfig-Extension',
        'AWSLambdaPowertools',
        'AWSOpenTelemetryDistro',
        'aws-otel-',
    )

    def _check_cross_account_layers(self):
        ## Prowler: awslambda_function_using_cross_account_layers
        key = 'lambdaCrossAccountLayer'
        layers = self.lambda_.get('Layers') or []
        if not layers:
            return
        account = self.lambda_.get('FunctionArn', '').split(':')[4:5]
        account = account[0] if account else None
        if not account:
            return
        other, awsPublished = [], []
        for layer in layers:
            arn = layer.get('Arn') or ''
            parts = arn.split(':')
            if len(parts) < 7 or parts[4] == account:
                continue
            if parts[6].startswith(self.AWS_PUBLISHED_LAYER_PREFIXES):
                awsPublished.append(arn)
            else:
                other.append(arn)
        if other:
            self.results[key] = [-1, ', '.join(other + awsPublished)]
        elif awsPublished:
            self.results[key] = [0, 'AWS-published layer(s) only: ' + ', '.join(awsPublished)]

    def _check_function_inside_vpc(self):
        ## Prowler: awslambda_function_inside_vpc
        if not (self.lambda_.get('VpcConfig') or {}).get('VpcId'):
            self.results['lambdaNotInVpc'] = [-1, 'No VpcConfig']

    LAMBDA_MIN_AZS = 2

    def _check_vpc_multi_az(self):
        ## Prowler: awslambda_function_vpc_multi_az. Functions outside a VPC
        ## are reported by lambdaNotInVpc only.
        vpc = self.lambda_.get('VpcConfig') or {}
        subnetIds = sorted(vpc.get('SubnetIds') or [])
        if not vpc.get('VpcId') or self.ec2_client is None:
            return
        if not subnetIds:
            self.results['lambdaVpcSingleAz'] = [-1, f"{vpc['VpcId']}: no subnets"]
            return
        key = ('ec2.describe_subnets', self.ec2_client.meta.region_name, tuple(subnetIds))
        try:
            resp = self._sharedMemo(key, lambda: self.ec2_client.describe_subnets(SubnetIds=subnetIds))
        except botocore.exceptions.ClientError as e:
            print(f"Unable to describe subnets for {self.function_name} ({e.response['Error']['Code']})")
            return
        azs = sorted({s.get('AvailabilityZone') for s in resp.get('Subnets', []) if s.get('AvailabilityZone')})
        if len(azs) < self.LAMBDA_MIN_AZS:
            self.results['lambdaVpcSingleAz'] = [-1, f"{vpc['VpcId']}: AZ(s) {', '.join(azs) or 'none'}"]

    def _check_function_url_cors(self):
        ## Prowler: awslambda_function_url_cors_policy
        try:
            configs = self._functionUrlConfigs().get('FunctionUrlConfigs') or []
        except botocore.exceptions.ClientError:
            return
        for config in configs:
            if '*' in ((config.get('Cors') or {}).get('AllowOrigins') or []):
                self.results['lambdaURLCorsWildcard'] = [-1, 'AllowOrigins: *']
                return

    def _cloudTrailTrails(self):
        region = self.cloudtrail_client.meta.region_name
        return self._sharedMemo(('cloudtrail', region, 'describe_trails'),
                                lambda: self.cloudtrail_client.describe_trails(includeShadowTrails=True).get('trailList', []))

    def _cloudTrailSelectors(self, trailArn):
        region = self.cloudtrail_client.meta.region_name
        return self._sharedMemo(('cloudtrail', region, 'get_event_selectors', trailArn),
                                lambda: self.cloudtrail_client.get_event_selectors(TrailName=trailArn))

    @staticmethod
    def _selectorsLogLambda(resp, functionArn, partition):
        for sel in resp.get('EventSelectors') or []:
            for res in sel.get('DataResources') or []:
                values = res.get('Values') or []
                if res.get('Type') == 'AWS::Lambda::Function' and (
                        functionArn in values or f'arn:{partition}:lambda' in values):
                    return True
        for sel in resp.get('AdvancedEventSelectors') or []:
            for fs in sel.get('FieldSelectors') or []:
                if fs.get('Field') == 'resources.type' and 'AWS::Lambda::Function' in (fs.get('Equals') or []):
                    return True
        return False

    def _check_invoke_cloudtrail_logging(self):
        ## Prowler: awslambda_function_invoke_api_operations_cloudtrail_logging_enabled
        if self.cloudtrail_client is None:
            return
        functionArn = self.lambda_.get('FunctionArn', '')
        partition = (functionArn.split(':') + ['', ''])[1] or 'aws'
        try:
            trails = self._cloudTrailTrails()
        except botocore.exceptions.ClientError as e:
            print(f"Unable to list CloudTrail trails ({e.response['Error']['Code']})")
            return
        unreadable = 0
        for trail in trails:
            arn = trail.get('TrailARN')
            if not arn:
                continue
            try:
                resp = self._cloudTrailSelectors(arn)
            except botocore.exceptions.ClientError:
                unreadable += 1
                continue
            if self._selectorsLogLambda(resp, functionArn, partition):
                return
        if unreadable:
            ## A trail we could not read may log Lambda data events; do not guess.
            self.results['lambdaInvokeNotLoggedByCloudTrail'] = [0, f'{unreadable} trail(s) unreadable']
            return
        self.results['lambdaInvokeNotLoggedByCloudTrail'] = [-1, 'No trail records Lambda data events']
