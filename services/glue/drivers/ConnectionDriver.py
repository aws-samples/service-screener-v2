import boto3
import botocore

from services.Evaluator import Evaluator


class ConnectionDriver(Evaluator):
    """
    Driver for checking AWS Glue database connection security settings.
    
    This driver evaluates database connection security configurations:
    - SSL enablement for JDBC connections
    """
    
    def __init__(self, connection, glueClient):
        """
        Initialize ConnectionDriver.
        
        Args:
            connection (dict): Database connection from get_connections()
            glueClient: Boto3 Glue client for API calls
        """
        super().__init__()
        self.connection = connection
        self.glueClient = glueClient
        
        # Set resource name to the connection name
        self._resourceName = f"Connection::{connection['Name']}"
        
        # Initialize check discovery
        self.init()
        
        # Store metadata using addII (after init() to avoid being cleared)
        self.addII('connectionName', connection['Name'])
        self.addII('connectionType', connection.get('ConnectionType', 'N/A'))
        self.addII('creationTime', connection.get('CreationTime'))
        self.addII('lastUpdatedTime', connection.get('LastUpdatedTime'))
    
    def _checkSslEnabled(self):
        """
        Check if SSL is enabled for database connections.
        
        For JDBC connections, verifies that JDBC_ENFORCE_SSL property is set to 'true'.
        
        Validates: Requirements 4.4, 6.1, 6.3, 6.4
        Reporter JSON key: SslEnabled
        """
        try:
            connectionType = self.connection.get('ConnectionType', '')
            connectionProperties = self.connection.get('ConnectionProperties', {})
            
            # SSL check is primarily relevant for JDBC connections
            if connectionType == 'JDBC':
                sslEnabled = connectionProperties.get('JDBC_ENFORCE_SSL', 'false')
                
                if sslEnabled.lower() == 'true':
                    self.results['SslEnabled'] = [1, 'Enabled']
                else:
                    self.results['SslEnabled'] = [-1, 'Disabled']
            else:
                # For non-JDBC connections, report as informational
                self.results['SslEnabled'] = [0, f'Not applicable for {connectionType} connection']
                
        except Exception as e:
            print(f"Error checking SSL enabled: {e}")
            self.results['SslEnabled'] = [0, f'Error: {str(e)}']

    ## Connection properties that carry a user name for an inline password,
    ## and the ones that point at a Secrets Manager secret instead.
    INLINE_USER_KEYS = ('USERNAME', 'KAFKA_SASL_SCRAM_USERNAME', 'KAFKA_SASL_PLAIN_USERNAME')
    SECRET_REF_KEYS = ('SECRET_ID', 'KAFKA_SASL_SCRAM_SECRETS_ARN')

    def _checkConnectionPasswordInline(self):
        """
        Prowler glue_catalog_connection_no_secrets, reworded: the connection
        has a user name but no Secrets Manager secret, so its password is
        stored inline in the connection. Decided from property NAMES only:
        Glue.py lists connections with HidePassword=True and the password
        value is never read.

        Reporter JSON key: ConnectionPasswordInline
        """
        props = self.connection.get('ConnectionProperties') or {}
        users = [k for k in self.INLINE_USER_KEYS if props.get(k)]
        if not users:
            return
        authSecret = (self.connection.get('AuthenticationConfiguration') or {}).get('SecretArn')
        if authSecret or any(props.get(k) for k in self.SECRET_REF_KEYS):
            self.results['ConnectionPasswordInline'] = [1, 'Credentials from AWS Secrets Manager']
        else:
            self.results['ConnectionPasswordInline'] = [
                -1, f"{', '.join(users)} set without a Secrets Manager secret (password stored in the connection)"]
