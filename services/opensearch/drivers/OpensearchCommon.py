import time
import datetime

from utils.Config import Config
from utils.Tools import _pr
from utils.Tools import _warn
from utils.Tools import aws_parseInstanceFamily
from utils.Policy import Policy
from utils.PolicyPrincipal import parsePolicy, iterStatements, statementIsPublic, statementAllowsAction
from services.Evaluator import Evaluator

class OpensearchCommon(Evaluator):
    NODES_LIMIT = 200
    
    def __init__(self, bConfig, domain, attr, osClient, cwClient):
        self.results = {}
        self.clientConfig = bConfig
        self.domain = domain
        self.osClient = osClient
        self.cwClient = cwClient
        
        # self.attribute = self.osClient.describe_domain(DomainName=self.domain)
        self.attribute = {'DomainStatus': attr}
        self.cluster_config = self.attribute["DomainStatus"]["ClusterConfig"]
        self.domain_config = self.osClient.describe_domain_config(DomainName=self.domain)

        self.aos_versions = self.osClient.list_versions(MaxResults=11)
        self.latest_version = self.aos_versions["Versions"][0]
        self.engine_version = self.attribute["DomainStatus"]["EngineVersion"]
        self.instance_type_details = self.osClient.list_instance_type_details(
            EngineVersion=self.engine_version
        )
    
        # Create a list of OpenSearch instance types.
        self.instance_type_list = []
        for idx, details in enumerate(self.instance_type_details["InstanceTypeDetails"]):
            self.instance_type_list.append(details["InstanceType"])
    
        # Initialize the evaluator.

        self._resourceName = domain

        self.init()
    
    def getCloudWatchData(self, metric, statistics=["Average"], time_ago=300, period=300):
        cw_client = self.cwClient
        
        sts_info = Config.get("stsInfo")
        client_id = sts_info["Account"]

        dimensions = [
            {"Name": "ClientId", "Value": client_id},
            {"Name": "DomainName", "Value": self.domain},
        ]

        stats = cw_client.get_metric_statistics(
            Dimensions=dimensions,
            Namespace="AWS/ES",
            MetricName=metric,
            StartTime=int(time.time())-time_ago,
            EndTime=int(time.time()),
            Period=period,
            Statistics=statistics
        )

        return stats    
        
    def _checkMasterNodes(self):
        enabled = self.cluster_config["DedicatedMasterEnabled"]
        if enabled:
            nodes = self.cluster_config["DedicatedMasterCount"]
            self.results["DedicatedMasterNodes"] = [-1, "No dedicated master nodes"]
            
            if nodes < 3:
                self.results["DedicatedMasterNodes"] = [-1, "Insufficient dedicated master nodes"]
                return
            if nodes % 2 == 0:
                self.results["DedicatedMasterNodes"] = [-1, "Wrong number of dedicated master nodes"]
                return
            self.results["DedicatedMasterNodes"] = [1, "Sufficient dedicated master nodes"]

    def _checkDataNodes(self):
        total_nodes = self.cluster_config['InstanceCount']
        master_enabled = self.cluster_config["DedicatedMasterEnabled"]
        master_nodes = 0
        if master_enabled:
            master_nodes = self.cluster_config['DedicatedMasterCount']
        warm_enabled = self.cluster_config["WarmEnabled"]
        warm_nodes = 0
        if warm_enabled:
            warm_nodes = self.cluster_config['WarmCount']
        data_nodes = total_nodes - master_nodes - warm_nodes
        
        if data_nodes < 3:
            self.results["DataNodes"] = [-1, "Insufficient data nodes"]
            return
        self.results["DataNodes"] = [1, "Sufficient data nodes"]

    def _checkAvailabilityZones(self):
        enabled = self.cluster_config["ZoneAwarenessEnabled"]
        self.results["AvailabilityZones"] = [-1, "Multi-AZ not enabled"]
        if enabled:
            self.results["AvailabilityZones"] = [1, "Multi-AZ enabled"]

    def _checkServiceSoftwareVersion(self):
        if 'DomainStatus' in self.attribute:
            if 'ServiceSoftwareOptions' in self.attribute['DomainStatus']:
                if 'UpdateAvailable' in self.attribute['DomainStatus']['ServiceSoftwareOptions']:
                    self.results["ServiceSoftwareVersion"] = [-1, "Upgrade to latest version"]

    def _checkEngineVersion(self):
        if self.engine_version != self.latest_version:
            self.results["EngineVersion"] = [-1, "Later Engine Versions Available"]

    def _checkFineGrainedAccessControl(self):
        self.results["FineGrainedAccessControl"] = [-1, "Not enabled"]
        
        if 'DomainStatus' in self.attribute:
            if 'AdvancedSecurityOptions' in self.attribute['DomainStatus']:
                if 'Enabled' in self.attribute['DomainStatus']['AdvancedSecurityOptions']:
                    self.results["FineGrainedAccessControl"] = [1, "Enabled"]

    def _checkInternalUserDatabaseEnabled(self):
        # Prowler opensearch_service_domains_internal_user_database_enabled
        aso = self.attribute['DomainStatus'].get('AdvancedSecurityOptions') or {}
        if aso.get('InternalUserDatabaseEnabled') is True:
            self.results['InternalUserDatabaseEnabled'] = [-1, 'Internal user database enabled']
        else:
            self.results['InternalUserDatabaseEnabled'] = [1, 'Internal user database disabled']

    def _checkDashboardsAuthNotCognitoOrSaml(self):
        # Prowler opensearch_service_domains_use_cognito_authentication_for_kibana
        status = self.attribute['DomainStatus']
        cognito = (status.get('CognitoOptions') or {}).get('Enabled') is True
        saml = ((status.get('AdvancedSecurityOptions') or {}).get('SAMLOptions') or {}).get('Enabled') is True
        if cognito or saml:
            self.results['DashboardsAuthNotCognitoOrSaml'] = [1, 'Cognito' if cognito else 'SAML']
        else:
            self.results['DashboardsAuthNotCognitoOrSaml'] = [-1, 'Neither Cognito nor SAML enabled']

    def _checkDomainWithinVpc(self):
        self.results["DomainWithinVPC"] = [-1, "Public"]
        if "DomainStatus" in self.attribute:
            if "VPCOptions" in self.attribute["DomainStatus"]:
                self.results["DomainWithinVPC"] = [1, "Private"]

    # OpenSearch data-plane (HTTP) actions. A public Allow on any of these exposes the
    # domain's REST API (search/index/delete) to any caller that can reach the endpoint.
    ES_HTTP_ACTIONS = [
        'es:ESHttpGet', 'es:ESHttpHead', 'es:ESHttpPost',
        'es:ESHttpPut', 'es:ESHttpPatch', 'es:ESHttpDelete',
    ]

    @staticmethod
    def _sourceIpRestricts(condition):
        """True if the Condition limits callers with a positive IpAddress match on
        aws:SourceIp to concrete CIDRs (a /0 range such as 0.0.0.0/0 or ::/0 does not
        restrict anything)."""
        if not isinstance(condition, dict):
            return False
        for operator, block in condition.items():
            if not isinstance(operator, str) or not isinstance(block, dict):
                continue
            op = operator.lower()
            if op.startswith('foranyvalue:'):
                op = op[len('foranyvalue:'):]
            if op != 'ipaddress':
                continue
            for key, value in block.items():
                if str(key).lower() != 'aws:sourceip':
                    continue
                values = value if isinstance(value, list) else [value]
                values = [str(v).strip() for v in values if v is not None]
                if values and not any(v.endswith('/0') or v in ('*', '') for v in values):
                    return True
        return False

    def _checkAccessPolicyPublic(self):
        key = 'AccessPolicyPublic'
        status = self.attribute.get('DomainStatus', {}) or {}

        vpc = status.get('VPCOptions') or {}
        if vpc.get('VPCId') or vpc.get('SubnetIds'):
            self.results[key] = [1, 'VPC domain - endpoint not reachable from the internet']
            return

        raw = status.get('AccessPolicies')
        if raw is None or (isinstance(raw, str) and raw.strip() == ''):
            self.results[key] = [1, 'No resource-based access policy']
            return

        policy = parsePolicy(raw)
        if policy is None:
            self.results[key] = [0, 'Unable to evaluate (UnparseableAccessPolicy)']
            return

        publicSids = []
        for idx, stmt in enumerate(iterStatements(policy)):
            # statementIsPublic: Allow + wildcard principal / NotPrincipal and no
            # org/account/VPC-endpoint scoping condition.
            if not statementIsPublic(stmt):
                continue
            if self._sourceIpRestricts(stmt.get('Condition')):
                continue
            if not statementAllowsAction(stmt, self.ES_HTTP_ACTIONS):
                continue
            publicSids.append(str(stmt.get('Sid') or f'#{idx}'))

        if publicSids:
            sids = ', '.join(publicSids)
            aso = status.get('AdvancedSecurityOptions') or {}
            fgac = aso.get('Enabled') is True
            anonymous = aso.get('AnonymousAuthEnabled') is True
            if fgac and not anonymous:
                # AWS documents an open resource policy as the recommended setup for FGAC:
                # every request must still authenticate (internal users, SAML/JWT or IAM),
                # so data is not anonymously accessible. Only network exposure remains.
                self.results[key] = [0, 'Public endpoint with open access policy (' + sids + '); fine-grained access control '
                                        'requires authentication for every request (anonymous auth disabled), but the '
                                        'endpoint is reachable from the internet - consider IP restriction or a VPC']
                return
            note = (' (fine-grained access control has anonymous authentication enabled)' if fgac else
                    ' (fine-grained access control is not enabled)')
            self.results[key] = [-1, 'Public endpoint with access policy allowing any principal without IP/org restriction: ' + sids + note]
            return

        self.results[key] = [1, 'Access policy does not allow anonymous access']

    def _checkInstanceVersion(self):
        instance_type = self.cluster_config["InstanceType"]
        self.results["LatestInstanceVersion"] = [1, instance_type]

        instance_info = aws_parseInstanceFamily(instance_type, region=self.osClient.meta.region_name)

        instance_prefix_arr = instance_info["prefixDetail"]
        instance_prefix_arr["version"] = int(instance_prefix_arr["version"]) + 1
        size = instance_info["suffix"]
        latest_instance = (
            instance_prefix_arr["family"]
            + str(instance_prefix_arr["version"])
            + instance_prefix_arr["attributes"]
            + size
            + ".search"
        )

        if latest_instance in self.instance_type_list:
            self.results["LatestInstanceVersion"] = [-1, instance_type]
            
    def _checkTSeriesForProduction(self):
        instance_type = self.cluster_config["InstanceType"]
        type_arr = instance_type.split(".")
        family = type_arr[0]
        family_char = list(family)
        if family_char[0] == "t":
            self.results["TSeriesForProduction"] = [-1, instance_type]

    def _checkEncryptionAtRest(self):
        self.results["EncyptionAtRest"] = [-1, "Disabled"]
        if 'DomainStatus' in self.attribute:
            if 'EncryptionAtRestOptions' in self.attribute['DomainStatus']:
                if 'Enabled' in self.attribute['DomainStatus']['EncryptionAtRestOptions']:
                    self.results["EncyptionAtRest"] = [1, "Enabled"]

    def _checkNodeToNodeEncryption(self):
        self.results["NodeToNodeEncryption"] = [-1, "Disabled"]
        if 'DomainStatus' in self.attribute:
            if 'NodeToNodeEncryptionOptions' in self.attribute['DomainStatus']:
                if 'Enabled' in self.attribute['DomainStatus']['NodeToNodeEncryptionOptions']:
                    self.results["NodeToNodeEncryption"] = [1, "Enabled"]
    
    def _checkTLSEnforced(self):
        self.results["TLSEnforced"] = [-1, "Disabled"]
        if 'DomainStatus' in self.attribute:
            if 'DomainEndpointOptions' in self.attribute['DomainStatus']:
                if 'EnforceHTTPS' in self.attribute['DomainStatus']['DomainEndpointOptions']:
                    self.results["TLSEnforced"] = [1, "Enabled"]
    
    def _checkSearchSlowLogs(self):
        self.results["SearchSlowLogs"] = [-1, "Disabled"]
        if 'DomainStatus' in self.attribute:
            if 'LogPublishingOptions' in self.attribute['DomainStatus']:
                if 'SEARCH_SLOW_LOGS' in self.attribute['DomainStatus']['LogPublishingOptions']:
                    self.results["SearchSlowLogs"] = [1, "Enabled"]

    def _checkApplicationLogs(self):
        self.results["ApplicationLogs"] = [-1, "Disabled"]
        if 'DomainStatus' in self.attribute:
            if 'LogPublishingOptions' in self.attribute['DomainStatus']:
                if 'ES_APPLICATION_LOGS' in self.attribute['DomainStatus']['LogPublishingOptions']:
                    self.results["ApplicationLogs"] = [1, "Enabled"]

    def _checkAuditLogs(self):
        self.results["AuditLogs"] = [-1, "Disabled"]
        if 'DomainStatus' in self.attribute:
            if 'LogPublishingOptions' in self.attribute['DomainStatus']:
                if 'AUDIT_LOGS' in self.attribute['DomainStatus']['LogPublishingOptions']:
                    self.results["AuditLogs"] = [1, "Enabled"]

    def _checkAutoTune(self):
        self.results["AutoTune"] = [-1, "Disabled"]
        if 'DomainStatus' in self.attribute:
            if 'AutoTuneOptions' in self.attribute['DomainStatus']:
                if 'State' in self.attribute['DomainStatus']['AutoTuneOptions']:
                    if self.attribute["DomainStatus"]["AutoTuneOptions"]["State"] == "ENABLED":
                        self.results["AutoTune"] = [1, "Enabled"]

    def _checkUltrawarmEnabled(self):
        self.results["UltrawarmEnabled"] = [-1, "Disabled"]
        if self.cluster_config["WarmEnabled"]:
            self.results["UltrawarmEnabled"] = [1, "Enabled"]

    def _checkColdStorage(self):
        self.results["ColdStorage"] = [-1, "Disabled"]
        if self.cluster_config.get("ColdStorageOptions", {}).get("Enabled", False):
            self.results["ColdStorage"] = [1, "Enabled"]
            
    def _checkEbsStorageUtilisation(self):
        metric = "FreeStorageSpace"
        stats = self.getCloudWatchData(metric)

        dp = stats.get("Datapoints")
        if len(dp) == 0:
            return
        
        free_space = dp[0]["Average"]

        try:
            ebs_vol_size = self.domain_config["DomainConfig"]["EBSOptions"]["Options"][
                "VolumeSize"
            ]
        except Exception as e:
            # print("Not EBSEnabled")
            self.results["EBSStorageUtilisation"] = [-1, "Not EBSEnabled"]
            return

        if free_space < 0.25 * (ebs_vol_size * 1000):
            self.results["EBSStorageUtilisation"] = [
                -1,
                f"{free_space} out of {ebs_vol_size * 1000} remaining",
            ]
            return
        
    def _checkClusterStatus(self):
        metrics = ["ClusterStatus.red", "ClusterStatus.yellow", "ClusterStatus.green"]

        for metric in metrics:
            stats = self.getCloudWatchData(metric)
            dp = stats.get("Datapoints")
            if dp and metric == "ClusterStatus.green":
                self.results["ClusterStatus"] = [1, metric]
            elif dp:
                self.results["ClusterStatus"] = [-1, metric]

    def _checkReplicaShard(self):
        self.results["ReplicaShard"] = [-1, None]

        active = "Shards.active"
        primary = "Shards.activePrimary"

        stats_active = self.getCloudWatchData(active)
        dp = stats_active.get("Datapoints")
        if len(dp) == 0:
            return
        
        dp_active = dp[0]["Average"]

        stats_primary = self.getCloudWatchData(primary)
        dp_primary = stats_primary.get("Datapoints")[0]["Average"]

        if dp_active - dp_primary:
            self.results["ReplicaShard"] = [1, "Enabled"]

    def _checkCloudWatchAlarms(self):
        """
        Validates presence of recommended CloudWatch alarms for OpenSearch domain.

        Checks for critical alarms:
        - ClusterStatus.red (cluster health)
        - ClusterStatus.yellow (replica issues)
        - FreeStorageSpace (storage capacity)
        - ClusterIndexWritesBlocked (write capacity)
        """
        # Define critical metrics that should have alarms
        critical_metrics = [
            "ClusterStatus.red",
            "ClusterStatus.yellow",
            "FreeStorageSpace",
            "ClusterIndexWritesBlocked"
        ]

        # Get STS info for account ID
        sts_info = Config.get("stsInfo")
        client_id = sts_info["Account"]

        # Check for alarms on each critical metric
        missing_alarms = []
        configured_alarms = []

        for metric in critical_metrics:
            try:
                # Check if alarms exist for this metric
                response = self.cwClient.describe_alarms_for_metric(
                    MetricName=metric,
                    Namespace="AWS/ES",
                    Dimensions=[
                        {"Name": "ClientId", "Value": client_id},
                        {"Name": "DomainName", "Value": self.domain}
                    ]
                )

                # Check if any alarms are configured
                if response.get("MetricAlarms"):
                    configured_alarms.append(metric)
                else:
                    missing_alarms.append(metric)

            except Exception as e:
                # If we can't check, assume missing
                missing_alarms.append(metric)

        # Evaluate results
        if len(missing_alarms) == 0:
            self.results["CloudWatchAlarms"] = [1, "All critical alarms configured"]
        elif len(missing_alarms) < len(critical_metrics):
            self.results["CloudWatchAlarms"] = [-1, f"Missing alarms: {', '.join(missing_alarms)}"]
        else:
            self.results["CloudWatchAlarms"] = [-1, "No CloudWatch alarms configured"]

            
    def __checkMasterNodeType(self):
        xmap = [
            {
                "instance_count": {"min": 1, "max": 10},
                "type": {"min_vcpu": 8, "min_memoryInGiB": 16},
            },
            {
                "instance_count": {"min": 11, "max": 30},
                "type": {"min_vcpu": 2, "min_memoryInGiB": 8},
            },
            {
                "instance_count": {"min": 31, "max": 75},
                "type": {"min_vcpu": 16, "min_memoryInGiB": 32},
            },
            {
                "instance_count": {"min": 76, "max": 125},
                "type": {"min_vcpu": 8, "min_memoryInGiB": 64},
            },
            {
                "instance_count": {"min": 126, "max": 200},
                "type": {"min_vcpu": 16, "min_memoryInGiB": 128},
            },
        ]

        instance_type = self.cluster_config["DedicatedMasterType"]
        instance_info = aws_parseInstanceFamily(instance_type)

        nodes = self.cluster_config["InstanceCount"]

        if nodes < 0 or nodes > self.NODES_LIMIT:
            print(_warn(f"{nodes} not within the range of 0 & {self.NODES_LIMIT}"))

        for row in xmap:
            if row["instance_count"]["min"] <= nodes <= row["instance_count"]["max"]:
                # Get instance attributes
                cpu = instance_info["specification"]["vcpu"]
                memory = instance_info["specification"]["memoryInGiB"]
                if not (
                    row["type"]["min_vcpu"] <= cpu
                    and row["type"]["min_memoryInGiB"] <= memory
                ):
                    self.results["MasterNodeType"] = [-1, instance_type]