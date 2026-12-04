import urllib.parse
from datetime import date
import threading

import boto3
import botocore
import json

from utils.Config import Config
from utils.Policy import Policy
from utils import PolicyPrincipal
from services.Evaluator import Evaluator, _isTransient

# Guards the once-per-Region fetch of Macie's bucket inventory (macie2.describe_buckets).
_macieInventoryLock = threading.Lock()

class S3Bucket(Evaluator):
    # Sentinel to distinguish "policy not yet fetched" from "fetched, no policy (None)"
    _POLICY_NOT_FETCHED = object()
    # Sentinels for the encryption cache: "not fetched yet" vs "fetched, not configured"
    _ENCRYPTION_NOT_FETCHED = object()
    _ENCRYPTION_NOT_CONFIGURED = object()

    def __init__(self, bucket, s3Client, macieClient=None):
        super().__init__()
        self.bucket = bucket
        self.s3Client = s3Client
        self.macieClient = macieClient

        self._resourceName = bucket

        # Cache for the bucket policy so we only call get_bucket_policy once per bucket
        # (used by _checkAccess, _checkTls and _checkWildcardPrincipalsActions).
        # The sentinel lets us cache a None result.
        self._bucketPolicy = S3Bucket._POLICY_NOT_FETCHED
        self._bucketPolicyError = None

        # Cache for the bucket encryption config so we only call get_bucket_encryption
        # once per bucket (used by both _checkEncrypted and _checkSSECBlocking).
        # Stores the raw response on success, or _ENCRYPTION_NOT_CONFIGURED when S3
        # reports ServerSideEncryptionConfigurationNotFoundError.
        self._bucketEncryption = S3Bucket._ENCRYPTION_NOT_FETCHED

        # Checks run concurrently (ThreadPoolExecutor in Evaluator.run by default),
        # so multiple checks can hit these cached accessors at the same time.
        # Per-instance locks make the fetch-and-cache atomic so each underlying
        # API call happens exactly once per bucket instead of racing.
        self._policyLock = threading.Lock()
        self._encryptionLock = threading.Lock()
        # Shared get_bucket_replication / get_bucket_versioning responses.
        self._cache = {}
        self._cacheLock = threading.Lock()
        # _checkAccess and _checkPublicAccessDocumentation share one access evaluation.
        self._accessResults = None
        self._accessLock = threading.Lock()

        self.init()

    def getBucketEncryption(self):
        """
        Fetch the bucket's default-encryption config once and cache it.

        Returns:
          - the raw get_bucket_encryption response dict on success
          - None when encryption is not configured
            (ServerSideEncryptionConfigurationNotFoundError)
        Re-raises any other ClientError to preserve the original per-check behaviour
        (where non-'not found' errors propagated to the Evaluator).
        """
        # Fast path: already cached (no lock needed for a plain reference read).
        if self._bucketEncryption is not S3Bucket._ENCRYPTION_NOT_FETCHED:
            return None if self._bucketEncryption is S3Bucket._ENCRYPTION_NOT_CONFIGURED \
                else self._bucketEncryption

        with self._encryptionLock:
            # Double-check inside the lock: another thread may have fetched while we waited.
            if self._bucketEncryption is not S3Bucket._ENCRYPTION_NOT_FETCHED:
                return None if self._bucketEncryption is S3Bucket._ENCRYPTION_NOT_CONFIGURED \
                    else self._bucketEncryption

            try:
                resp = self.s3Client.get_bucket_encryption(Bucket=self.bucket)
                self._bucketEncryption = resp
                return resp
            except botocore.exceptions.ClientError as e:
                if e.response['Error']['Code'] == 'ServerSideEncryptionConfigurationNotFoundError':
                    self._bucketEncryption = S3Bucket._ENCRYPTION_NOT_CONFIGURED
                    return None
                # Any other error: cache nothing and re-raise, matching original behaviour.
                raise

    def _cachedCall(self, name, fn):
        """Run fn() once per bucket and cache the response or the ClientError
        (re-raised to every caller), so checks sharing an API do not refetch."""
        with self._cacheLock:
            if name not in self._cache:
                try:
                    self._cache[name] = ('ok', fn())
                except botocore.exceptions.ClientError as e:
                    self._cache[name] = ('err', e)
            kind, val = self._cache[name]
        if kind == 'err':
            raise val
        return val

    def getBucketReplication(self):
        return self._cachedCall('replication', lambda: self.s3Client.get_bucket_replication(Bucket=self.bucket))

    def getBucketVersioning(self):
        return self._cachedCall('versioning', lambda: self.s3Client.get_bucket_versioning(Bucket=self.bucket))

    def policyAllowsPublicRead(self, policy_document):
        """
        Check if the policy allows public read access
        
        Args:
            policy_document (str): The bucket policy as a string
        
        Returns:
            bool: True if policy allows public read access, False otherwise
        """
        if not policy_document:
            return False
            
        # Handles every wildcard-principal form ("*", {"AWS": "*"}, {"AWS": ["*"]}),
        # wildcard actions (s3:*, s3:Get*, *) and scoping Conditions.
        return PolicyPrincipal.policyIsPublic(policy_document, ['s3:GetObject', 's3:GetObjectVersion', 's3:ListBucket'])
    
    def policyAllowsPublicWrite(self, policy_document):
        """
        Check if the policy allows public write access
        
        Args:
            policy_document (str): The bucket policy as a string
        
        Returns:
            bool: True if policy allows public write access, False otherwise
        """
        if not policy_document:
            return False
            
        # Handles every wildcard-principal form ("*", {"AWS": "*"}, {"AWS": ["*"]}),
        # wildcard actions (s3:*, s3:Get*, *) and scoping Conditions.
        return PolicyPrincipal.policyIsPublic(policy_document, ['s3:PutObject', 's3:DeleteObject'])

    def getBucketPolicy(self):
        # Fast path: already cached (including a cached None).
        if self._bucketPolicy is not S3Bucket._POLICY_NOT_FETCHED:
            return self._bucketPolicy

        with self._policyLock:
            # Double-check inside the lock: another thread may have fetched while we waited.
            if self._bucketPolicy is not S3Bucket._POLICY_NOT_FETCHED:
                return self._bucketPolicy

            # Default to None so any error path caches/returns None, matching the
            # original implicit `return None` behaviour.
            policy_result = None
            policy_error = None
            try:
                policy = self.s3Client.get_bucket_policy(
                    Bucket=self.bucket
                )
                policy_result = policy['Policy']
            except botocore.exceptions.ClientError as e:
                # Original behaviour: NoSuchBucketPolicy -> None; any other ClientError
                # also fell through to None (the default above).
                code = e.response['Error']['Code']
                if code == 'NoSuchBucketPolicy':
                    policy_result = None
                else:
                    # e.g. AccessDenied: the policy exists or may exist but
                    # could not be read. Checks must not treat this as "no policy".
                    policy_error = code

            # Publish to the cache only once, after it's fully computed, so other
            # threads never observe a transient/partial value.
            self._bucketPolicyError = policy_error
            self._bucketPolicy = policy_result
            return self._bucketPolicy
    
    def aclAllowsPublicRead(self, bucket_acl):
        acl_allows_public_read = False
        for grant in bucket_acl['Grants']:
            if grant['Grantee']['Type'] == 'Group' and grant['Grantee']['URI'] == 'http://acs.amazonaws.com/groups/global/AllUsers' and grant['Permission'] == 'READ':
                acl_allows_public_read = True
                break
        return acl_allows_public_read
    
    def aclAllowsPublicWrite(self, bucket_acl):
        acl_allows_public_write = False
        for grant in bucket_acl['Grants']:
            if grant['Grantee']['Type'] == 'Group' and grant['Grantee']['URI'] == 'http://acs.amazonaws.com/groups/global/AllUsers' and grant['Permission'] == 'WRITE':
                acl_allows_public_write = True
                break
        return acl_allows_public_write 

    def _checkEncrypted(self):
        self.results['ServerSideEncrypted'] = [1, 'On']
        # Shared cached fetch; returns None when encryption is not configured
        # (equivalent to the original ServerSideEncryptionConfigurationNotFoundError path).
        # Keep the original behaviour of swallowing any other ClientError here.
        try:
            resp = self.getBucketEncryption()
        except botocore.exceptions.ClientError:
            return

        if resp is None:
            self.results['ServerSideEncrypted'] = [-1, 'Off']
            return

        if "kms" not in resp.get('ServerSideEncryptionConfiguration').get('Rules')[0].get('ApplyServerSideEncryptionByDefault').get('SSEAlgorithm'):
            self.results['SSEWithKMS'] = [1, 'On']

    def _checkAccess(self):
        self.results.update(self.getAccessResults())

    def getAccessResults(self):
        """Evaluate public access once per bucket and return the result entries
        (PublicAccessBlock, AccessControlList, PublicRead/WriteAccessBlock).
        Checks run in a thread pool, so readers must call this instead of
        reading self.results, which another check may not have filled yet."""
        with self._accessLock:
            if self._accessResults is None:
                self._accessResults = self._evaluateAccess()
            return dict(self._accessResults)

    def _evaluateAccess(self):
        results = {}
        results['PublicAccessBlock'] = [-1, 'Off']

        public_policy_restricted = False
        try:
            resp = self.s3Client.get_public_access_block(
                Bucket=self.bucket
            )
            public_policy_restricted = resp['PublicAccessBlockConfiguration']['RestrictPublicBuckets']
            pab_all_true = True
            for param, val in resp['PublicAccessBlockConfiguration'].items():
                if val == False:
                   pab_all_true = False
            if pab_all_true:
                results['PublicAccessBlock'] = [1, 'On']
        except botocore.exceptions.ClientError as e:
            # No PAB config = no restriction; stay [-1, 'Off'] and still
            # evaluate ACL/policy below so read/write exposure is reported
            if e.response['Error']['Code'] != 'NoSuchPublicAccessBlockConfiguration':
                print(f"get_public_access_block failed for {self.bucket}: {e.response['Error']['Code']}")

        public_acl_restricted = False
        bucket_acl = None
        try:
            bucket_acl = self.s3Client.get_bucket_acl(
                Bucket=self.bucket
            )
            results['AccessControlList'] = [-1, 'Enabled']
        except botocore.exceptions.ClientError as e:
            if e.response['Error']['Code'] == 'NoSuchAcl':
                public_acl_restricted = True
                results['AccessControlList'] = [1, 'Disabled']
                # Don't return - continue with public access checks

        policy = self.getBucketPolicy()    
        # Policy unreadable (e.g. AccessDenied) and not neutralised by
        # RestrictPublicBuckets: we cannot claim public access is prohibited.
        policy_unknown = bool(self._bucketPolicyError) and not public_policy_restricted
        unknown_msg = f'Unable to evaluate (bucket policy: {self._bucketPolicyError})'

        # Check public read access (handle None bucket_acl)
        policy_blocks_read = not self.policyAllowsPublicRead(policy)
        acl_blocks_read = public_acl_restricted or (bucket_acl and not self.aclAllowsPublicRead(bucket_acl))
        
        if acl_blocks_read and policy_unknown:
            results['PublicReadAccessBlock'] = [0, unknown_msg]
        elif (public_policy_restricted or policy_blocks_read) and acl_blocks_read:
            results['PublicReadAccessBlock'] = [1, 'Prohibited'] 
        else:
            results['PublicReadAccessBlock'] = [-1, 'NotProhibited'] 
        
        # Check public write access (handle None bucket_acl)
        policy_blocks_write = not self.policyAllowsPublicWrite(policy)
        acl_blocks_write = public_acl_restricted or (bucket_acl and not self.aclAllowsPublicWrite(bucket_acl))
        
        if acl_blocks_write and policy_unknown:
            results['PublicWriteAccessBlock'] = [0, unknown_msg]
        elif (public_policy_restricted or policy_blocks_write) and acl_blocks_write:
            results['PublicWriteAccessBlock'] = [1, 'Prohibited'] 
        else:
            results['PublicWriteAccessBlock'] = [-1, 'NotProhibited']

        return results

    def _checkMfaDeleteAndVersioning(self):
        self.results['MFADelete'] = [-1, 'Off']
        self.results['BucketVersioning'] = [-1, 'Off']
        
        try:
            resp = self.getBucketVersioning()
            if resp.get('Status') == "MFADelete":
                self.results['MFADelete'] = [1, 'On']
            
            if resp.get('Status') == "Enabled":
                self.results['BucketVersioning'] = [1, 'On']
        except botocore.exceptions.ClientError as e:
            print("[{}] Unable to get Bucket Versioning Informaton, skip".format(self.bucket))

    def _checkObjectLock(self):
        self.results['ObjectLock'] = [1, 'On']
        try:
            resp = self.s3Client.get_object_lock_configuration(
                Bucket=self.bucket
            )
        except botocore.exceptions.ClientError as e:
            code = e.response['Error']['Code']
            if code == 'ObjectLockConfigurationNotFoundError':
                self.results['ObjectLock'] = [-1, 'Off']
            else:
                # Any other error (AccessDenied, throttle, ...) is not a pass.
                print("[{}] Unable to get Object Lock config ({}), skip".format(self.bucket, code))
                self.results['ObjectLock'] = [0, 'Unable to check']

    def _checkBucketReplication(self):
        try:
            resp = self.getBucketReplication()
            self.results['BucketReplication'] = [1, 'On']
            
            # Check if cross-region replication
            rules = resp.get('ReplicationConfiguration', {}).get('Rules', [])
            if rules:
                target_bucket = rules[0].get('Destination', {}).get('Bucket', '').split(':')[-1]
                if target_bucket:
                    # Use cached bucket location if available
                    source_region = Config.get(f's3::bucket_region::{self.bucket}')
                    if not source_region:
                        source_loc = self.s3Client.get_bucket_location(Bucket=self.bucket)
                        source_region = source_loc.get('LocationConstraint') or 'us-east-1'
                        Config.set(f's3::bucket_region::{self.bucket}', source_region)
                    
                    target_loc = self.s3Client.get_bucket_location(Bucket=target_bucket)
                    target_region = target_loc.get('LocationConstraint') or 'us-east-1'
                    
                    if source_region != target_region:
                        self.results['CrossRegionReplication'] = [1, 'On']
                        
        except botocore.exceptions.ClientError as e:
            code = e.response['Error']['Code']
            if code == 'ReplicationConfigurationNotFoundError':
                self.results['BucketReplication'] = [-1, 'Off']
            else:
                # Any other error (AccessDenied, throttle, ...) is not a pass.
                print("[{}] Unable to get Replication config ({}), skip".format(self.bucket, code))
                self.results['BucketReplication'] = [0, 'Unable to check']

    def _checkLifecycle(self):
        self.results['BucketLifecycle'] = [1, 'On']
        try:
            resp = self.s3Client.get_bucket_lifecycle(
                Bucket=self.bucket
            )
        except botocore.exceptions.ClientError as e:
            code = e.response['Error']['Code']
            if code == 'NoSuchLifecycleConfiguration':
                self.results['BucketLifecycle'] = [-1, 'Off']
            else:
                # Any other error (AccessDenied, throttle, ...) is not a pass.
                print("[{}] Unable to get Lifecycle config ({}), skip".format(self.bucket, code))
                self.results['BucketLifecycle'] = [0, 'Unable to check']

    def _checkLogging(self):
        self.results['BucketLogging'] = [1, 'On']
        try:
            resp = self.s3Client.get_bucket_logging(
                Bucket=self.bucket
            )
            ele = resp.get('LoggingEnabled')
            if not ele:
                self.results['BucketLogging'] = [-1, 'Off']
        except botocore.exceptions.ClientError as e:
            # A real error must not be reported as a pass. Record "unable to check"
            # and surface the actual error code instead of leaving the [1,'On'] default.
            code = e.response['Error']['Code']
            print("[{}] Unable to get Logging config ({}), skip".format(self.bucket, code))
            self.results['BucketLogging'] = [0, 'Unable to check']
    
    def _checkEventNotif(self):
        # Default to Off, then upgrade if any notification destination is configured.
        # NOTE (bugfix): get_bucket_notification_configuration returns HTTP 200 with an
        # empty container when notifications are off -- it does NOT raise, and there is
        # no 'NoSuchNotificationConfiguration' error code. The previous implementation
        # only set a result inside an except branch for that non-existent code, so the
        # response was never inspected and EventNotification was effectively never set.
        self.results['EventNotification'] = [-1, 'Off']
        try:
            resp = self.s3Client.get_bucket_notification_configuration(
                Bucket=self.bucket
            )
            # Any non-empty destination list means event notifications are enabled.
            notificationKeys = [
                'TopicConfigurations',
                'QueueConfigurations',
                'LambdaFunctionConfigurations',
                'EventBridgeConfiguration',
            ]
            for key in notificationKeys:
                if resp.get(key):
                    self.results['EventNotification'] = [1, 'On']
                    break
        except botocore.exceptions.ClientError as e:
            # A real error (AccessDenied, throttle, etc.) is NOT the same as "Off".
            code = e.response['Error']['Code']
            print("[{}] Unable to get Event Notification config ({}), skip".format(self.bucket, code))
            self.results['EventNotification'] = [0, 'Unable to check']
    
    def _getDefaultStorageClass(self):
        """The bucket's default storage class (STANDARD or INTELLIGENT_TIERING),
        or None when it cannot be read: botocore older than 1.44.14 has no
        GetBucketDefaultStorageClass, directory buckets do not support it, or the
        call is denied. S3 returns STANDARD when no default is set."""
        try:
            resp = self.s3Client.get_bucket_default_storage_class(Bucket=self.bucket)
        except AttributeError:
            return None
        except botocore.exceptions.ClientError as e:
            print("[{}] Unable to get default storage class ({}), using object sample".format(
                self.bucket, e.response['Error']['Code']))
            return None
        cfg = resp.get('DefaultStorageClassConfiguration') or {}
        return cfg.get('DefaultStorageClass') or 'STANDARD'

    def _checkIntelligentTiering(self): 
        key = 'ObjectsInIntelligentTier'
        default = self._getDefaultStorageClass()
        if default:
            self.addII('defaultStorageClass', default)
        try:
            resp = self.s3Client.list_objects_v2(
                Bucket=self.bucket,
                MaxKeys=10  # Check only first 10 objects for performance
            )
            contents = resp.get('Contents', [])
        except botocore.exceptions.ClientError as e:
            code = e.response['Error']['Code']
            print("[{}] Unable to get Tier Information ({}), skip".format(self.bucket, code))
            if default == 'INTELLIGENT_TIERING':
                self.results[key] = [1, 'Bucket default storage class is INTELLIGENT_TIERING']
            elif default:
                self.results[key] = [-1, f'Bucket default storage class is {default}; set INTELLIGENT_TIERING as the bucket default']
            else:
                self.results[key] = [0, 'Unable to check']
            return

        notIT = [obj.get('StorageClass', 'STANDARD') for obj in contents
                 if obj.get('StorageClass', 'STANDARD') != 'INTELLIGENT_TIERING']

        if default == 'INTELLIGENT_TIERING':
            if notIT:
                self.results[key] = [1, f'Bucket default storage class is INTELLIGENT_TIERING; '
                                        f'older objects are still in {notIT[0]} (a lifecycle transition moves them)']
            else:
                self.results[key] = [1, 'Bucket default storage class is INTELLIGENT_TIERING']
            return

        if not contents:
            self.results[key] = [1, 'No Objects' + (f' (bucket default storage class is {default})' if default else '')]
            return

        if notIT:
            if default:
                self.results[key] = [-1, f'Bucket default storage class is {default} and objects are in {notIT[0]}; '
                                         'set INTELLIGENT_TIERING as the bucket default']
            else:
                self.results[key] = [-1, f'Mixed storage classes (found {notIT[0]})']
            return

        if default:
            self.results[key] = [1, f'Sample of {len(contents)} objects in Intelligent Tiering (set per request; '
                                    f'bucket default is {default})']
        else:
            self.results[key] = [1, f'Sample of {len(contents)} objects in Intelligent Tiering']
            
    def _checkTls(self):
        self.results['TlsEnforced'] = [-1, 'Off']
        
        policy_str = self.getBucketPolicy()
        if not policy_str:
            return
            
        try:
            policy = json.loads(policy_str)
            for statement in policy['Statement']: 
                condition = statement.get('Condition', {})
                if not condition:
                    continue

                bool_conditions = condition.get('Bool', {})
                secure_transport = bool_conditions.get('aws:SecureTransport')
                
                if statement['Effect'] == "Deny" and secure_transport == "false":
                    self.results['TlsEnforced'] = [1, 'On']
                    return
                elif statement['Effect'] == "Allow" and secure_transport == "true":
                    self.results['TlsEnforced'] = [1, 'On']
                    return
                    
        except (json.JSONDecodeError, KeyError):
            return

    def _checkBucketOwnerEnforced(self):
        """
        Check if Bucket Owner Enforced setting is enabled.
        This setting disables ACLs and ensures bucket owner has full control.
        """
        self.results['BucketOwnerEnforced'] = [-1, 'Off']
        
        try:
            resp = self.s3Client.get_bucket_ownership_controls(Bucket=self.bucket)
            ownership = resp.get('OwnershipControls', {}).get('Rules', [])
            
            if ownership and len(ownership) > 0:
                object_ownership = ownership[0].get('ObjectOwnership')
                if object_ownership == 'BucketOwnerEnforced':
                    self.results['BucketOwnerEnforced'] = [1, 'On']
                else:
                    self.results['BucketOwnerEnforced'] = [-1, f'Set to {object_ownership}']
                    
        except botocore.exceptions.ClientError as e:
            if e.response['Error']['Code'] == 'OwnershipControlsNotFoundError':
                # No ownership controls configured - ACLs are still enabled
                self.results['BucketOwnerEnforced'] = [-1, 'Not Configured']
            else:
                # Other errors - unable to check
                print(f"[{self.bucket}] Unable to get Ownership Controls: {e.response['Error']['Code']}")

    def _checkTransferAcceleration(self):
        """
        Check if Transfer Acceleration is enabled for the bucket.
        Transfer Acceleration uses CloudFront edge locations for faster uploads/downloads.
        """
        self.results['TransferAcceleration'] = [-1, 'Off']
        
        try:
            resp = self.s3Client.get_bucket_accelerate_configuration(Bucket=self.bucket)
            status = resp.get('Status')
            
            if status == 'Enabled':
                self.results['TransferAcceleration'] = [1, 'On']
            elif status == 'Suspended':
                self.results['TransferAcceleration'] = [-1, 'Suspended']
            # If no Status field, it means acceleration is not configured (default Off)
                
        except botocore.exceptions.ClientError as e:
            # Empty response or error means acceleration not configured
            print(f"[{self.bucket}] Unable to get Transfer Acceleration config: {e.response['Error']['Code']}")

    def _checkCloudWatchRequestMetrics(self):
        """
        Check if CloudWatch request metrics are enabled for the bucket.
        Request metrics provide visibility into bucket operations and access patterns.
        """
        self.results['CloudWatchRequestMetrics'] = [-1, 'Off']
        
        try:
            resp = self.s3Client.list_bucket_metrics_configurations(Bucket=self.bucket)
            metrics_configs = resp.get('MetricsConfigurationList', [])
            
            if metrics_configs and len(metrics_configs) > 0:
                self.results['CloudWatchRequestMetrics'] = [1, f'{len(metrics_configs)} configuration(s)']
            # Empty list means no metrics configured
                
        except botocore.exceptions.ClientError as e:
            print(f"[{self.bucket}] Unable to get CloudWatch Metrics config: {e.response['Error']['Code']}")

    def _checkWildcardPrincipalsActions(self):
        """
        Check for wildcard principals or wildcard actions in bucket policy Allow statements.
        Wildcard principals ("*") grant access to anyone, and wildcard actions grant all permissions.
        This is a critical security risk and common source of data breaches.
        """
        self.results['WildcardPrincipalsActions'] = [1, 'No risky wildcards']
        
        policy_str = self.getBucketPolicy()
        if not policy_str:
            if self._bucketPolicyError:
                self.results['WildcardPrincipalsActions'] = [
                    0, f'Unable to evaluate (bucket policy: {self._bucketPolicyError})'
                ]
            # No policy means no wildcard risk
            return
            
        try:
            policy = json.loads(policy_str)
            risky_statements = []
            
            # iterStatements accepts a single-object Statement as well as a list.
            for idx, statement in enumerate(PolicyPrincipal.iterStatements(policy)):
                effect = statement.get('Effect')
                
                # Only check Allow statements (Deny with wildcards is actually restrictive)
                if effect != 'Allow':
                    continue
                
                # Wildcard principal in any form ("*", {"AWS": "*"}, a list with "*").
                # Allow + NotPrincipal grants everyone except the listed principals.
                has_wildcard_principal = (
                    PolicyPrincipal.principalIsWildcard(statement.get('Principal'))
                    or 'NotPrincipal' in statement
                )
                
                # Check for wildcard actions
                actions = statement.get('Action', [])
                if isinstance(actions, str):
                    actions = [actions]
                
                has_wildcard_action = False
                for action in actions:
                    if action == '*' or action == 's3:*':
                        has_wildcard_action = True
                        break
                
                # Check if there are mitigating conditions
                has_conditions = bool(statement.get('Condition'))
                
                # Flag risky wildcards (wildcards without strong conditions)
                if has_wildcard_principal or has_wildcard_action:
                    risk_type = []
                    if has_wildcard_principal:
                        risk_type.append('wildcard principal')
                    if has_wildcard_action:
                        risk_type.append('wildcard action')
                    
                    risk_desc = ' and '.join(risk_type)
                    if has_conditions:
                        risky_statements.append(f"Statement {idx}: {risk_desc} (has conditions)")
                    else:
                        risky_statements.append(f"Statement {idx}: {risk_desc} (no conditions)")
            
            if risky_statements:
                self.results['WildcardPrincipalsActions'] = [-1, '; '.join(risky_statements)]
                
        except (json.JSONDecodeError, KeyError) as e:
            print(f"[{self.bucket}] Unable to parse bucket policy: {e}")

    def _checkSSECBlocking(self):
        """
        Check if SSE-C (Server-Side Encryption with Customer-Provided Keys) is blocked.
        AWS recommends blocking SSE-C and using SSE-S3 or SSE-KMS instead to reduce
        operational complexity and key management risks.
        """
        self.results['SSECBlocking'] = [-1, 'SSE-C not blocked']
        
        # Check if bucket policy blocks SSE-C
        policy_blocks_ssec = False
        policy_str = self.getBucketPolicy()
        
        if policy_str:
            try:
                policy = json.loads(policy_str)
                
                for statement in policy.get('Statement', []):
                    effect = statement.get('Effect')
                    
                    # Look for Deny statements that block SSE-C
                    if effect == 'Deny':
                        condition = statement.get('Condition', {})
                        
                        # Check for SSE-C blocking conditions
                        string_equals = condition.get('StringEquals', {})
                        string_not_equals = condition.get('StringNotEquals', {})
                        
                        # Common pattern: Deny if SSE-C algorithm is specified
                        if 's3:x-amz-server-side-encryption-customer-algorithm' in string_equals:
                            policy_blocks_ssec = True
                            break
                        
                        # Alternative pattern: Deny if not using SSE-S3 or SSE-KMS
                        sse_algorithm = string_not_equals.get('s3:x-amz-server-side-encryption', '')
                        if sse_algorithm:
                            # If the policy denies anything that's not SSE-S3 or KMS, it blocks SSE-C
                            if isinstance(sse_algorithm, str) and sse_algorithm in ['AES256', 'aws:kms']:
                                policy_blocks_ssec = True
                                break
                            elif isinstance(sse_algorithm, list) and any(alg in ['AES256', 'aws:kms'] for alg in sse_algorithm):
                                policy_blocks_ssec = True
                                break
                            
            except (json.JSONDecodeError, KeyError) as e:
                print(f"[{self.bucket}] Unable to parse bucket policy for SSE-C check: {e}")
        
        # Check if default encryption is configured (SSE-S3 or SSE-KMS)
        # Shared cached fetch; None means not configured (previously the
        # ServerSideEncryptionConfigurationNotFoundError branch -> has_default_encryption stays False).
        has_default_encryption = False
        try:
            resp = self.getBucketEncryption()
            if resp is not None:
                rules = resp.get('ServerSideEncryptionConfiguration', {}).get('Rules', [])

                if rules:
                    sse_algorithm = rules[0].get('ApplyServerSideEncryptionByDefault', {}).get('SSEAlgorithm', '')
                    if sse_algorithm in ['AES256', 'aws:kms']:
                        has_default_encryption = True

        except botocore.exceptions.ClientError as e:
            if e.response['Error']['Code'] != 'ServerSideEncryptionConfigurationNotFoundError':
                print(f"[{self.bucket}] Unable to get encryption config: {e.response['Error']['Code']}")
        
        # Evaluate SSE-C blocking status
        if policy_blocks_ssec and has_default_encryption:
            self.results['SSECBlocking'] = [1, 'SSE-C blocked (policy + default encryption)']
        elif policy_blocks_ssec:
            self.results['SSECBlocking'] = [1, 'SSE-C blocked (policy only)']
        elif has_default_encryption:
            self.results['SSECBlocking'] = [-1, 'Default encryption set but no policy blocking SSE-C']
        # else: remains as 'SSE-C not blocked'

    def _checkPublicAccessDocumentation(self):
        """
        Check if public buckets have proper approval documentation via tags.
        Public access should be intentional and documented with approval tags.
        """
        self.results['PublicAccessDocumentation'] = [1, 'Not public or documented']
        
        # First, determine if bucket is public
        is_public = False
        
        # Public when public read or write is not prohibited. Computed here (shared,
        # evaluated once) rather than read from self.results, which _checkAccess may
        # not have written yet when checks run concurrently.
        access = self.getAccessResults()
        if access['PublicReadAccessBlock'][0] == -1 or access['PublicWriteAccessBlock'][0] == -1:
            is_public = True
        
        # If not public, pass the check
        if not is_public:
            return
        
        # Bucket is public - check for approval tags
        try:
            resp = self.s3Client.get_bucket_tagging(Bucket=self.bucket)
            tags = resp.get('TagSet', [])
            
            # Look for approval tags
            has_approval = False
            approval_tags = ['PublicAccessApproved', 'PublicApproved', 'ApprovedPublic']
            
            for tag in tags:
                key = tag.get('Key', '')
                value = tag.get('Value', '')
                
                # Check if any approval tag exists with value 'true' or 'yes'
                if key in approval_tags and value.lower() in ['true', 'yes', '1']:
                    has_approval = True
                    break
            
            if has_approval:
                self.results['PublicAccessDocumentation'] = [1, 'Public with approval tag']
            else:
                self.results['PublicAccessDocumentation'] = [-1, 'Public without approval tag']
                
        except botocore.exceptions.ClientError as e:
            if e.response['Error']['Code'] == 'NoSuchTagSet':
                # No tags means no approval documentation
                self.results['PublicAccessDocumentation'] = [-1, 'Public without tags']
            else:
                print(f"[{self.bucket}] Unable to get tags: {e.response['Error']['Code']}")
                self.results['PublicAccessDocumentation'] = [-1, 'Public, unable to check tags']

    def _checkUnpredictableBucketNames(self):
        """
        Check if bucket name follows unpredictable naming patterns.
        Predictable names (sequential numbers, dates, common words) make enumeration easier.
        This is a defense-in-depth measure - proper access controls are more important.
        """
        import re
        
        self.results['UnpredictableBucketNames'] = [1, 'Unpredictable']
        
        bucket_name = self.bucket.lower()
        predictability_issues = []
        
        # Check for sequential numbers (3+ digits in a row)
        if re.search(r'\d{3,}', bucket_name):
            predictability_issues.append('sequential numbers')
        
        # Check for date patterns (YYYY, YYYYMM, YYYYMMDD, YYYY-MM-DD)
        date_patterns = [
            r'20\d{2}',  # Years 2000-2099
            r'19\d{2}',  # Years 1900-1999
            r'20\d{6}',  # YYYYMMDD
            r'\d{4}-\d{2}-\d{2}',  # YYYY-MM-DD
        ]
        for pattern in date_patterns:
            if re.search(pattern, bucket_name):
                predictability_issues.append('date pattern')
                break
        
        # Check for common words (simplified list)
        common_words = [
            'test', 'demo', 'prod', 'production', 'dev', 'development',
            'staging', 'stage', 'backup', 'data', 'logs', 'temp',
            'bucket', 'storage', 'files', 'assets', 'images', 'videos'
        ]
        for word in common_words:
            if word in bucket_name:
                predictability_issues.append(f'common word: {word}')
                break
        
        # Check for very short names (< 10 chars, easier to guess)
        if len(bucket_name) < 10:
            predictability_issues.append('short name')
        
        # Check for simple patterns (repeated characters, simple sequences)
        if re.search(r'(.)\1{2,}', bucket_name):  # 3+ repeated chars
            predictability_issues.append('repeated characters')
        
        # If issues found, flag as predictable
        if predictability_issues:
            issues_str = ', '.join(predictability_issues[:3])  # Limit to first 3
            self.results['UnpredictableBucketNames'] = [-1, f'Predictable: {issues_str}']

    # ------------------------------------------------------------------
    # WAFS2027 checks
    # ------------------------------------------------------------------
    def _checkReplicationMetrics(self):
        """Replication rules without S3 Replication metrics (and so without RTC,
        which requires metrics) give no visibility into replication lag or
        failures. Not applicable (no result) when replication is not configured."""
        key = 's3ReplicationNoMetrics'
        try:
            resp = self.getBucketReplication()
        except botocore.exceptions.ClientError as e:
            code = e.response['Error']['Code']
            if code != 'ReplicationConfigurationNotFoundError':
                self.results[key] = [0, f'Unable to evaluate ({code})']
            return

        rules = [r for r in resp.get('ReplicationConfiguration', {}).get('Rules', []) or []
                 if r.get('Status') == 'Enabled']
        if not rules:
            return

        noMetrics, noRtc = [], []
        for idx, rule in enumerate(rules):
            dest = rule.get('Destination', {}) or {}
            rid = rule.get('ID') or f'rule#{idx}'
            if (dest.get('Metrics', {}) or {}).get('Status') != 'Enabled':
                noMetrics.append(rid)
            if (dest.get('ReplicationTime', {}) or {}).get('Status') != 'Enabled':
                noRtc.append(rid)

        if noMetrics:
            self.results[key] = [-1, f"Replication metrics disabled for rule(s): {', '.join(noMetrics[:5])}"]
        elif noRtc:
            self.results[key] = [1, f"Metrics enabled; RTC off for rule(s): {', '.join(noRtc[:5])}"]
        else:
            self.results[key] = [1, 'Replication metrics and RTC enabled']

    @staticmethod
    def _lifecycleRuleIsBucketWide(rule):
        """True when the lifecycle rule applies to every object in the bucket."""
        if rule.get('Prefix'):
            return False
        flt = rule.get('Filter')
        if flt is None:
            return True
        if not isinstance(flt, dict):
            return False
        # Filter {} or Filter {'Prefix': ''} cover the whole bucket; Tag/And/size
        # filters only cover a subset.
        return all(k == 'Prefix' and not v for k, v in flt.items())

    def _checkVersionedNoncurrentExpiry(self):
        """Versioned buckets without a NoncurrentVersionExpiration lifecycle
        action keep every overwritten/deleted object version forever. Not
        applicable (no result) when versioning has never been enabled."""
        key = 's3VersionedNoNoncurrentExpiry'
        try:
            status = self.getBucketVersioning().get('Status')
        except botocore.exceptions.ClientError as e:
            self.results[key] = [0, f"Unable to evaluate ({e.response['Error']['Code']})"]
            return
        if status not in ('Enabled', 'Suspended'):
            return

        try:
            rules = self.s3Client.get_bucket_lifecycle_configuration(Bucket=self.bucket).get('Rules', []) or []
        except botocore.exceptions.ClientError as e:
            code = e.response['Error']['Code']
            if code == 'NoSuchLifecycleConfiguration':
                self.results[key] = [-1, f'Versioning {status}; no lifecycle configuration']
            else:
                self.results[key] = [0, f'Unable to evaluate ({code})']
            return

        expiring = [r for r in rules if r.get('Status') == 'Enabled' and r.get('NoncurrentVersionExpiration')]
        if any(S3Bucket._lifecycleRuleIsBucketWide(r) for r in expiring):
            self.results[key] = [1, 'Noncurrent version expiration configured']
        elif expiring:
            # Scoped rules only: some prefixes/tags are covered, others may not be.
            self.results[key] = [0, 'Noncurrent version expiration configured only for filtered subsets']
        else:
            self.results[key] = [-1, f'Versioning {status}; no enabled noncurrent version expiration rule']

    def getMacieInventory(self):
        """Macie bucket inventory for this Region, fetched once per scan via
        describe_buckets. Returns ('ok', {bucketName: metadata}) or ('err', msg)."""
        if self.macieClient is None:
            return ('err', 'Unable to evaluate (no Macie client)')
        region = self.macieClient.meta.region_name
        ## Config persists across accounts in a --sequential multi-account run:
        ## key by account as well as region.
        acct = (Config.get('stsInfo', {}) or {}).get('Account', 'default')
        cfgKey = f's3::macieBucketInventory::{acct}::{region}'
        with _macieInventoryLock:
            cached = Config.get(cfgKey, None)
            if cached is not None:
                return cached
            try:
                inv = {}
                for page in self.macieClient.get_paginator('describe_buckets').paginate():
                    for b in page.get('buckets', []) or []:
                        if b.get('bucketName'):
                            inv[b['bucketName']] = b
                out = ('ok', inv)
            except botocore.exceptions.ClientError as e:
                err = e.response.get('Error', {})
                if _isTransient(e):
                    # Throttling / 5xx: not cached, the next bucket retries.
                    return ('err', f"Unable to evaluate ({err.get('Code', 'Unknown')})")
                if err.get('Code') == 'AccessDeniedException' and 'not enabled' in (err.get('Message') or '').lower():
                    out = ('err', 'Macie not enabled in this Region')
                else:
                    out = ('err', f"Unable to evaluate ({err.get('Code', 'Unknown')})")
            except botocore.exceptions.EndpointConnectionError:
                out = ('err', 'Unable to evaluate (Macie endpoint not available in this Region)')
            Config.set(cfgKey, out)
            return out

    def _checkMacieBucketMonitored(self):
        """Bucket is neither monitored by Macie automated sensitive data
        discovery nor included in a recurring Macie classification job."""
        key = 'macieBucketsNotMonitored'
        kind, data = self.getMacieInventory()
        if kind != 'ok':
            self.results[key] = [0, data]
            return
        meta = data.get(self.bucket)
        if meta is None:
            self.results[key] = [0, 'Bucket not yet in Macie inventory']
            return
        jobs = meta.get('jobDetails', {}) or {}
        if meta.get('automatedDiscoveryMonitoringStatus') == 'MONITORED':
            self.results[key] = [1, 'Monitored by automated sensitive data discovery']
        elif jobs.get('isMonitoredByJob') == 'TRUE':
            self.results[key] = [1, 'Monitored by a recurring classification job']
        elif 'UNKNOWN' in (jobs.get('isMonitoredByJob'), jobs.get('isDefinedInJob')):
            # Macie could not retrieve job data for this bucket.
            self.results[key] = [0, 'Unable to evaluate (job data unavailable)']
        elif jobs.get('isDefinedInJob') == 'TRUE':
            self.results[key] = [-1, 'Only covered by one-time classification job(s); not continuously monitored']
        else:
            self.results[key] = [-1, 'Not monitored by automated discovery or any classification job']
