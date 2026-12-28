from services.Evaluator import Evaluator
from services.ec2.drivers.Ec2NetworkInterface import getSubnetRouting, evaluatePlacement
from packaging.version import Version

from utils.Tools import _pr


class ElasticacheCommon(Evaluator):
    def __init__(self, cluster, client, driver_info):
        super().__init__()
        self.cluster = cluster
        self.client = client
        self.driver_info = driver_info

    def _checkEngineVersion(self):
        cluster_engine_version = Version(self.cluster.get('EngineVersion'))
        engine_versions = self.driver_info.get(
            'engine_veresions').get(self.cluster.get('Engine'))
        # highlight if not listed and not a top-3 redis patch version
        if cluster_engine_version not in engine_versions and not any([cluster_engine_version >= i for i in engine_versions[:3]]):
            self.results['EngineVersionUnlisted'] = [-1,
                                                     f"using {self.cluster.get('EngineVersion')}"]
            return
        # highlight if not a top 3 version
        if not any([cluster_engine_version >= i for i in engine_versions[:3]]):
            self.results['EngineVersion'] = [-1,
                                             f"using {self.cluster.get('EngineVersion')}"]

    def _checkEncryption(self):
        # Flags when either in-transit or at-rest encryption is missing; the message names
        # which one(s), so this single key covers both (WAFS2027 SEC08-BP02 / SEC09-BP02).
        stringBuild = []
        if self.cluster.get('TransitEncryptionEnabled') is not True:
            stringBuild.append('in transit')
        if self.cluster.get('AtRestEncryptionEnabled') is not True:
            stringBuild.append('at rest')

        if len(stringBuild) > 0:
            msg = f"Not using encryption {' and '.join(stringBuild)}"
            if self.cluster.get('Engine') == 'memcached' and 'at rest' in stringBuild:
                msg += (" (node-based Memcached clusters do not support encryption at rest;"
                        " migrate to ElastiCache Serverless for Memcached, or to Valkey/Redis OSS,"
                        " to encrypt data at rest)")
            self.results['EncInTransitAndRest'] = [-1, msg]
        else:
            self.results['EncInTransitAndRest'] = [1, 'Encryption in transit and at rest enabled']

    def _checkDefaultParamGroup(self):
        if self.cluster.get('CacheParameterGroup').get('CacheParameterGroupName').startswith("default."):
            self.results['DefaultParamGroup'] = [-1, ""]

    def _checkRInstanceFamily(self):
        instance_type = self.cluster.get('CacheNodeType').removeprefix('cache.')
        if instance_type[0] != 'r':
            self.results['RInstanceType'] = [-1, instance_type]

    def _checkLatestInstanceFamily(self):
        instance_type = self.cluster.get('CacheNodeType').removeprefix('cache.')
        if instance_type.split('.')[0] not in self.driver_info.get('latest_instances').get(self.cluster.get('Engine')):
            self.results['LatestInstance'] = [-1, instance_type]

    def _subnetGroups(self):
        # {CacheSubnetGroupName: [subnetId, ...]}, read once per region per scan.
        def fetch():
            out = {}
            for page in self.client.get_paginator('describe_cache_subnet_groups').paginate():
                for g in page.get('CacheSubnetGroups', []):
                    out[g['CacheSubnetGroupName']] = [s.get('SubnetIdentifier') for s in g.get('Subnets', [])]
            return out
        return self._sharedMemo((self.client.meta.region_name, 'describe_cache_subnet_groups'), fetch)

    def _checkPublicSubnet(self):
        # Prowler elasticache_cluster_uses_public_subnet: a subnet is public when its
        # effective route table sends 0.0.0.0/0 or ::/0 to an internet gateway.
        ec2Client = (self.driver_info or {}).get('ec2Client')
        groupName = self.cluster.get('CacheSubnetGroupName')
        if ec2Client is None or not groupName:
            return
        subnetIds = self._subnetGroups().get(groupName)
        if subnetIds is None:
            self.results['PublicSubnet'] = [0, 'Unable to evaluate (subnet group {} not found)'.format(groupName)]
            return
        self.results['PublicSubnet'] = evaluatePlacement(subnetIds, getSubnetRouting(ec2Client))

    def _checkClusterNotification(self):
        if self.cluster.get('NotificationConfiguration') is None:
            self.results['EnableNotification'] = [-1, '']
        return
    def _checkIdleTimeout(self):
        """
        Check if server-side idle timeout is properly configured.
        Only checks non-default parameter groups.
        Recommended timeout: 300-600 seconds.
        """
        param_group_name = self.cluster.get('CacheParameterGroup', {}).get('CacheParameterGroupName')

        # Skip if using default parameter group (already flagged by DefaultParamGroup check)
        if param_group_name and param_group_name.startswith('default.'):
            return

        # Only check Redis clusters (Memcached doesn't have timeout parameter)
        if self.cluster.get('Engine') != 'redis':
            return

        try:
            response = self.client.describe_cache_parameters(
                CacheParameterGroupName=param_group_name,
                Source='user'
            )

            # Find the timeout parameter
            timeout_param = next(
                (p for p in response.get('Parameters', []) if p.get('ParameterName') == 'timeout'),
                None
            )

            if timeout_param:
                timeout_value = int(timeout_param.get('ParameterValue', '0'))
                if timeout_value == 0:
                    self.results['IdleTimeout'] = [-1, 'Idle timeout is disabled (0 seconds)']
                elif timeout_value > 600:
                    self.results['IdleTimeout'] = [-1, f'Idle timeout is too high ({timeout_value} seconds, recommend 300-600)']
        except Exception as e:
            # Silently skip if parameter group cannot be accessed
            pass

        return

