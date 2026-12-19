import boto3
import botocore

from services.Evaluator import Evaluator
from services.ec2.drivers.Ec2UserDataScan import findSecretsInPairs, describeSecretPairs


class JobDriver(Evaluator):
    """
    Driver for checking AWS Glue ETL job security configurations.
    
    This driver evaluates ETL job security settings:
    - S3 encryption
    - CloudWatch logs encryption
    - Job bookmark encryption
    - Logging enablement
    """
    
    ## GlueVersionCurrent: 6.0 and later are current; 2.0 and earlier reached
    ## end of life on 2026-04-01 (Glue version support policy).
    CURRENT_MIN = (6, 0)
    EOL_MAX = (2, 0)
    LATEST = '6.1'
    ## Command.Name values that are not Spark (Python shell, Ray).
    NON_SPARK_COMMANDS = ('pythonshell', 'glueray')

    def __init__(self, job, glueClient):
        """
        Initialize JobDriver.
        
        Args:
            job (dict): ETL job configuration from get_job() or list_jobs()
            glueClient: Boto3 Glue client for API calls
        """
        super().__init__()
        self.job = job
        self.glueClient = glueClient
        
        # Set resource name to unique identifier
        self._resourceName = f"Job::{job['Name']}"
        
        # Initialize check discovery
        self.init()
        
        # Store metadata using addII (after init() to avoid being cleared)
        self.addII('jobName', job['Name'])
        self.addII('role', job.get('Role'))
        self.addII('createdOn', str(job.get('CreatedOn', 'N/A')))
        self.addII('lastModifiedOn', str(job.get('LastModifiedOn', 'N/A')))
        self.addII('securityConfiguration', job.get('SecurityConfiguration', 'None'))
        
        # Cache security configuration details
        self._securityConfig = None
        self._securityConfigFetched = False
    
    def _getSecurityConfiguration(self):
        """
        Fetch and cache the security configuration details.
        
        Returns:
            dict: Security configuration details or None if not configured
        """
        if self._securityConfigFetched:
            return self._securityConfig
        
        self._securityConfigFetched = True
        
        securityConfigName = self.job.get('SecurityConfiguration')
        if not securityConfigName:
            return None
        
        try:
            response = self.glueClient.get_security_configuration(Name=securityConfigName)
            self._securityConfig = response.get('SecurityConfiguration', {})
            return self._securityConfig
        except botocore.exceptions.ClientError as e:
            error_code = e.response['Error']['Code']
            if error_code == 'EntityNotFoundException':
                print(f"Security configuration '{securityConfigName}' not found for job {self.job['Name']}")
            elif error_code != 'AccessDenied':
                print(f"Error fetching security configuration: {error_code}")
            return None
        except Exception as e:
            print(f"Unexpected error fetching security configuration: {e}")
            return None
    
    def _commandName(self):
        return ((self.job.get('Command') or {}).get('Name') or '').lower()

    def _glueVersionNumber(self):
        """GlueVersion ('6.1') as an int tuple ((6, 1)), or None when it does
        not parse. A tuple, not a float: float('6.10') < float('6.9')."""
        try:
            return tuple(int(p) for p in str(self.job.get('GlueVersion', '0.9')).split('.'))
        except (TypeError, ValueError):
            return None

    def _checkS3Encryption(self):
        """
        Check if S3 encryption is enabled for the ETL job.
        
        Validates: Requirements 4.8
        Reporter JSON key: JobS3Encryption
        """
        try:
            securityConfig = self._getSecurityConfiguration()
            
            if not securityConfig:
                self.results['JobS3Encryption'] = [-1, 'No Security Configuration']
                return
            
            encryptionConfig = securityConfig.get('EncryptionConfiguration', {})
            s3Encryption = encryptionConfig.get('S3Encryption', [])
            
            if not s3Encryption:
                self.results['JobS3Encryption'] = [-1, 'S3 Encryption Not Configured']
                return
            
            # Check if any S3 encryption is enabled (not DISABLED)
            for s3Config in s3Encryption:
                encryptionMode = s3Config.get('S3EncryptionMode', 'DISABLED')
                if encryptionMode != 'DISABLED':
                    kmsKeyArn = s3Config.get('KmsKeyArn', 'N/A')
                    self.results['JobS3Encryption'] = [1, f'Enabled (Mode: {encryptionMode}, KMS Key: {kmsKeyArn})']
                    return
            
            # All encryption modes are DISABLED
            self.results['JobS3Encryption'] = [-1, 'S3 Encryption Disabled']
            
        except Exception as e:
            print(f"Error checking S3 encryption for job {self.job['Name']}: {e}")
            self.results['JobS3Encryption'] = [0, f'Error: {str(e)}']
    
    def _checkCloudWatchLogsEncryption(self):
        """
        Check if CloudWatch logs encryption is enabled for the ETL job.
        
        Validates: Requirements 4.9
        Reporter JSON key: JobCloudWatchLogsEncryption
        """
        try:
            securityConfig = self._getSecurityConfiguration()
            
            if not securityConfig:
                self.results['JobCloudWatchLogsEncryption'] = [-1, 'No Security Configuration']
                return
            
            encryptionConfig = securityConfig.get('EncryptionConfiguration', {})
            cloudWatchEncryption = encryptionConfig.get('CloudWatchEncryption', {})
            
            encryptionMode = cloudWatchEncryption.get('CloudWatchEncryptionMode', 'DISABLED')
            
            if encryptionMode == 'SSE-KMS':
                kmsKeyArn = cloudWatchEncryption.get('KmsKeyArn', 'N/A')
                self.results['JobCloudWatchLogsEncryption'] = [1, f'Enabled (Mode: {encryptionMode}, KMS Key: {kmsKeyArn})']
            elif encryptionMode == 'DISABLED':
                self.results['JobCloudWatchLogsEncryption'] = [-1, 'CloudWatch Logs Encryption Disabled']
            else:
                self.results['JobCloudWatchLogsEncryption'] = [0, f'Unknown mode: {encryptionMode}']
            
        except Exception as e:
            print(f"Error checking CloudWatch logs encryption for job {self.job['Name']}: {e}")
            self.results['JobCloudWatchLogsEncryption'] = [0, f'Error: {str(e)}']
    
    def _checkBookmarkEncryption(self):
        """
        Check if job bookmark encryption is enabled for the ETL job.
        
        Validates: Requirements 4.10
        Reporter JSON key: JobBookmarkEncryption
        """
        try:
            securityConfig = self._getSecurityConfiguration()
            
            if not securityConfig:
                self.results['JobBookmarkEncryption'] = [-1, 'No Security Configuration']
                return
            
            encryptionConfig = securityConfig.get('EncryptionConfiguration', {})
            bookmarkEncryption = encryptionConfig.get('JobBookmarksEncryption', {})
            
            encryptionMode = bookmarkEncryption.get('JobBookmarksEncryptionMode', 'DISABLED')
            
            if encryptionMode == 'CSE-KMS':
                kmsKeyArn = bookmarkEncryption.get('KmsKeyArn', 'N/A')
                self.results['JobBookmarkEncryption'] = [1, f'Enabled (Mode: {encryptionMode}, KMS Key: {kmsKeyArn})']
            elif encryptionMode == 'DISABLED':
                self.results['JobBookmarkEncryption'] = [-1, 'Job Bookmark Encryption Disabled']
            else:
                self.results['JobBookmarkEncryption'] = [0, f'Unknown mode: {encryptionMode}']
            
        except Exception as e:
            print(f"Error checking bookmark encryption for job {self.job['Name']}: {e}")
            self.results['JobBookmarkEncryption'] = [0, f'Error: {str(e)}']
    
    def _checkLoggingEnabled(self):
        """
        Check if logging is enabled for the ETL job.
        
        This checks if continuous logging is configured via the LogUri parameter.
        
        Validates: Requirements 4.11
        Reporter JSON key: JobLoggingEnabled
        """
        try:
            logUri = self.job.get('LogUri')
            
            if logUri:
                self.results['JobLoggingEnabled'] = [1, f'Enabled (LogUri: {logUri})']
            else:
                self.results['JobLoggingEnabled'] = [-1, 'Logging Not Configured']
            
        except Exception as e:
            print(f"Error checking logging for job {self.job['Name']}: {e}")
            self.results['JobLoggingEnabled'] = [0, f'Error: {str(e)}']
    
    def _checkJobBookmarkEnabled(self):
        """
        Check if job bookmarks are enabled for the ETL job.
        
        Job bookmarks help track processed data and prevent duplicate processing.
        This is separate from bookmark encryption - a job can have bookmarks enabled
        but not encrypted.
        
        Reporter JSON key: JobBookmarkEnabled
        """
        try:
            defaultArgs = self.job.get('DefaultArguments', {})
            bookmarkOption = defaultArgs.get('--job-bookmark-option', 'job-bookmark-disable')
            
            # Valid enabled options: job-bookmark-enable, job-bookmark-pause
            # Disabled option: job-bookmark-disable
            if bookmarkOption in ['job-bookmark-enable', 'job-bookmark-pause']:
                self.results['JobBookmarkEnabled'] = [1, f'Enabled (Option: {bookmarkOption})']
            elif bookmarkOption == 'job-bookmark-disable':
                self.results['JobBookmarkEnabled'] = [-1, 'Job Bookmarks Disabled']
            else:
                self.results['JobBookmarkEnabled'] = [0, f'Unknown option: {bookmarkOption}']
            
        except Exception as e:
            print(f"Error checking job bookmark enablement for job {self.job['Name']}: {e}")
            self.results['JobBookmarkEnabled'] = [0, f'Error: {str(e)}']
    
    ## Worker types with a .GRAVITON twin in the Glue WorkerType enum
    ## (Standard, G.025X and Z.2X have none).
    GRAVITON_TWIN_WORKERS = ('G.1X', 'G.2X', 'G.4X', 'G.8X', 'G.12X', 'G.16X',
                             'R.1X', 'R.2X', 'R.4X', 'R.8X')
    GRAVITON_MIN_VERSION = (6, 0)

    def _checkGlueGravitonWorker(self):
        """Spark job on Glue 6.0+ whose worker type has a Graviton twin but
        does not use it (Graviton: up to 30% faster, 10% lower price).

        Reporter JSON key: GlueGravitonWorker
        """
        if self._commandName() in self.NON_SPARK_COMMANDS:
            return
        version = self._glueVersionNumber()
        if version is None or version < self.GRAVITON_MIN_VERSION:
            return
        workerType = self.job.get('WorkerType') or ''
        if workerType.upper().endswith('.GRAVITON'):
            self.results['GlueGravitonWorker'] = [1, workerType]
        elif workerType in self.GRAVITON_TWIN_WORKERS:
            self.results['GlueGravitonWorker'] = [-1, f'{workerType} -> {workerType}.GRAVITON']

    ## Python shell: Python 2 reached end of life on 2026-04-01 and Python 3.6
    ## (PythonVersion '3' on Glue 1.0) on 2026-06-01 (Glue version support policy).
    PYTHONSHELL_EOL_GLUE_MAX = (1, 0)
    PYTHONSHELL_EOL_PYTHON = ('2', '3.6')

    def _checkPythonShellEol(self):
        glueVersion = self.job.get('GlueVersion', '0.9')
        pythonVersion = str((self.job.get('Command') or {}).get('PythonVersion') or '')
        version = self._glueVersionNumber()
        if pythonVersion in self.PYTHONSHELL_EOL_PYTHON or (version is not None and version <= self.PYTHONSHELL_EOL_GLUE_MAX):
            self.results['GlueVersionCurrent'] = [-1, f'End-of-life Python shell: Glue {glueVersion}, Python {pythonVersion or "default"} (end of life 2026-04-01 for Python 2, 2026-06-01 for Python 3.6; set GlueVersion 6.0 and PythonVersion 3)']

    def _checkGlueVersionCurrent(self):
        """
        Check if the ETL job is using a current Glue version.
        
        Compares GlueVersion as a number against CURRENT_MIN and EOL_MAX, so a
        new release does not need a code change. Python shell and Ray jobs are
        skipped, except that a Python shell job on Glue 1.0 or earlier, or on
        Python 2 / 3.6, is flagged as end of life. Otherwise GlueVersion does
        not change a Python shell job, and Ray runs only on Glue 4.0.
        
        Reporter JSON key: GlueVersionCurrent
        """
        try:
            if self._commandName() == 'pythonshell':
                self._checkPythonShellEol()
                return
            if self._commandName() in self.NON_SPARK_COMMANDS:
                return

            glueVersion = self.job.get('GlueVersion', '0.9')  # Default to 0.9 if not set
            version = self._glueVersionNumber()

            if version is None:
                self.results['GlueVersionCurrent'] = [0, f'Version: {glueVersion} (Verify if current)']
            elif version <= self.EOL_MAX:
                self.results['GlueVersionCurrent'] = [-1, f'End-of-life version: {glueVersion} (end of life 2026-04-01; upgrade to {self.LATEST})']
            elif version < self.CURRENT_MIN:
                self.results['GlueVersionCurrent'] = [-1, f'Old version: {glueVersion} (Consider upgrading to {self.LATEST})']
            else:
                self.results['GlueVersionCurrent'] = [1, f'Current version: {glueVersion}']
            
        except Exception as e:
            print(f"Error checking Glue version for job {self.job['Name']}: {e}")
            self.results['GlueVersionCurrent'] = [0, f'Error: {str(e)}']


    def _checkJobArgumentsSecrets(self):
        """
        Prowler glue_etl_jobs_no_secrets_in_arguments. Reads DefaultArguments
        and NonOverridableArguments that get_jobs already returned. Only the
        argument name and the kind of credential are reported, never the value.

        Reporter JSON key: JobArgumentsSecrets
        """
        pairs = list((self.job.get('DefaultArguments') or {}).items()) \
            + list((self.job.get('NonOverridableArguments') or {}).items())
        if not pairs:
            return
        found = findSecretsInPairs(pairs)
        if found:
            self.results['JobArgumentsSecrets'] = [
                -1, 'Job argument(s) hold a credential: ' + describeSecretPairs(found) + ' (values masked)']
        else:
            self.results['JobArgumentsSecrets'] = [1, f'No credential patterns in {len(pairs)} job argument(s)']
