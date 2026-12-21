import botocore

from utils.Config import Config
from utils import CostExplorer
from utils.Tools import _pr, _warn, _pi
from services.Service import Service
##import drivers here
from services.rds.drivers.RdsCommon import RdsCommon
from services.rds.drivers.RdsMysql import RdsMysql
from services.rds.drivers.RdsMariadb import RdsMariadb
from services.rds.drivers.RdsMysqlAurora import RdsMysqlAurora
from services.rds.drivers.RdsPostgres import RdsPostgres
from services.rds.drivers.RdsPostgresAurora import RdsPostgresAurora
from services.rds.drivers.RdsMssql import RdsMssql
from services.rds.drivers.RdsSecretsManager import RdsSecretsManager
from services.rds.drivers.RdsSecretsVsDB import RdsSecretsVsDB
from services.rds.drivers.RdsSecurityGroup import RdsSecurityGroup
from services.rds.drivers.RdsSnapshot import RdsSnapshot

from datetime import datetime, timedelta, time, timezone

class Rds(Service):
    CHARTSTYPE = {
        'RDS Price': 'bar',
        'RDS Price per Instance Type': 'bar',
        'RDS Price per Engine': 'bar',
        'RDS Price per Deployment Option': 'bar'
    }
    def __init__(self, region):
        super().__init__(region)
        
        ssBoto = self.ssBoto
        self.rdsClient = ssBoto.client('rds', config=self.bConfig)
        self.ec2Client = ssBoto.client('ec2', config=self.bConfig)
        self.ctClient = ssBoto.client('cloudtrail', config=self.bConfig)
        self.smClient = ssBoto.client('secretsmanager', config=self.bConfig)
        self.cwClient = ssBoto.client('cloudwatch', config=self.bConfig)
        self.ceClient = ssBoto.client('ce', config=self.bConfig)
        self.orgClient = ssBoto.client('organizations', config=self.bConfig)
        self.setChartsType(self.CHARTSTYPE)
        
        self.secrets = []
        self.hasCEPermission = True

    engineDriver = {
        'mariadb': 'Mariadb',
        'mysql': 'Mysql',
        'aurora-mysql': 'MysqlAurora',
        'postgres': 'Postgres',
        'aurora-postgresql': 'PostgresAurora',
        'sqlserver': 'Mssql'
    }
    
    def getResources(self):
        p = {}
        
        results = self.rdsClient.describe_db_instances(**p)
        
        arr = results.get('DBInstances')
        while results.get('Marker') is not None:
            p['Marker'] = results.get('Marker')
            results = self.rdsClient.describe_db_instances(**p)
            arr = arr + results.get('DBInstances')

        arr = [v for v in arr if v['DBInstanceStatus'].lower() not in ('deleting', 'failed', 'restore-error')
               and not v['DBInstanceStatus'].lower().startswith('incompatible')]
        
        if not self.tags:
            return arr
        
        finalArr = []
        for i, detail in enumerate(arr):
            if self.resourceHasTags(detail['TagList']):
                finalArr.append(arr[i])
        
        return finalArr    
        
    def getClusters(self):
        p = {}
        results = self.rdsClient.describe_db_clusters(**p)
        
        arr = results.get('DBClusters')
        while results.get('Marker') is not None:
            p['Marker'] = results.get('Marker')
            results = self.rdsClient.describe_db_clusters(**p)
            
            arr = arr + results.get('DBClusters')

        if not self.tags:
            return arr
        
        finalArr = []
        for i, detail in enumerate(arr):
            if self.resourceHasTags(detail['TagList']):
                finalArr.append(arr[i])
            
        return finalArr
            
    # rds describe_db_cluster_snapshots also returns DocumentDB and Neptune
    # cluster snapshots; those engines are not RDS and are skipped here.
    NON_RDS_SNAPSHOT_ENGINES = ('docdb', 'neptune')

    def getManualSnapshots(self):
        # DB snapshots and DB cluster snapshots owned by this account: manual
        # ones plus AWS Backup-managed DB snapshots (SnapshotType='awsbackup',
        # which does not apply to Aurora / DB cluster snapshots). Automated
        # snapshots mirror the source DB (already covered by StorageEncrypted)
        # and cannot be shared.
        snaps = []
        for op, key, isCluster, snapType in (('describe_db_snapshots', 'DBSnapshots', False, 'manual'),
                                             ('describe_db_snapshots', 'DBSnapshots', False, 'awsbackup'),
                                             ('describe_db_cluster_snapshots', 'DBClusterSnapshots', True, 'manual')):
            try:
                for page in self.rdsClient.get_paginator(op).paginate(SnapshotType=snapType):
                    snaps += [(s, isCluster) for s in page.get(key, [])]
            except botocore.exceptions.ClientError as e:
                _warn("Unable to list RDS {} snapshots ({}): {}".format(snapType, op, e.response.get('Error', {}).get('Code')))

        snaps = [(s, c) for (s, c) in snaps
                 if (s.get('Engine') or '').lower() not in self.NON_RDS_SNAPSHOT_ENGINES]

        if not self.tags:
            return snaps
        return [(s, c) for (s, c) in snaps if self.resourceHasTags(s.get('TagList', []))]

    def getOrgAccounts(self, accountId=None):
        # Only readable from the Organizations management / delegated admin
        # account; None means org membership cannot be verified. The result
        # is account-wide, so it is fetched once per scan (not per region).
        cacheKey = 'rds::orgAccounts::{}'.format(accountId)
        cached = Config.get(cacheKey, None)
        if cached is not None:
            return cached.get('accounts')
        try:
            accounts = set()
            for page in self.orgClient.get_paginator('list_accounts').paginate():
                accounts |= {a['Id'] for a in page.get('Accounts', [])}
        except botocore.exceptions.ClientError as e:
            # Not in an organization: every other account is external (empty
            # set). Any other error: membership unknown (None).
            code = e.response.get('Error', {}).get('Code')
            accounts = set() if code == 'AWSOrganizationsNotInUseException' else None
        Config.set(cacheKey, {'accounts': accounts})
        return accounts

    def getSecrets(self):
        p = {"IncludePlannedDeletion": False, "MaxResults": 10}
        
        results = self.smClient.list_secrets(**p)
        self.registerSecrets(results)
        
        NextToken = results.get('NextToken')
        while NextToken != None:
            p['NextToken'] = NextToken
            results = self.smClient.list_secrets(**p)
            NextToken = results.get('NextToken')
            
            self.registerSecrets(results)
            
    def registerSecrets(self, results):
        for secret in results.get('SecretList'):
            if self.tags:
                if not 'Tags' in secret:
                    print('Tags not supported in this region: [{}], ignoring tags filter'.format(self.region))
                    continue
                
                if self.resourceHasTags(secret['Tags']) == False:
                    continue
            
            resp = self.smClient.describe_secret(SecretId=secret['ARN'])
            self.secrets.append(resp)
    
    def getCEResults(self, groupBy, filter):
        ## Fix for 30 days data
        endDate = datetime.now().date()
        startDate = endDate - timedelta(days=30)
        response = {}

        if self.hasCEPermission == True and CostExplorer.enabled():
            try:
                response = CostExplorer.costAndUsage(
                    self.ceClient,
                    TimePeriod={"Start": str(startDate), "End": str(endDate)},
                    Granularity="MONTHLY",
                    Metrics=["UnblendedCost"],
                    GroupBy=[{"Type": "DIMENSION", "Key": groupBy}, {"Type": "DIMENSION", "Key": "REGION"}],
                    Filter=filter,
                )
            except botocore.exceptions.ClientError as e:
                self.hasCEPermission = False
                eCode = e.response['Error']['Code']
                eMsg = e.response['Error']['Message']
                print("Rds.py error: {}, {}".format(eCode, eMsg))
                print("[Skipped] RDS Cost Breakdown Charts")

        return response
    
    
    def getRDSCost(self, dimension, unuse_group=[]):
        """RDS cost in this region by one dimension. The query is account-wide,
        grouped by REGION as well, so every region reuses one answer."""
        results = {}
        filter = {"Dimensions": {"Key": "SERVICE", "Values": ["Amazon Relational Database Service"]}}
        response = self.getCEResults(dimension, filter)
        if response == {}:
            return results

        for item in response.get('ResultsByTime'):
            for group in item.get("Groups"):
                if 'Keys' in group:
                    if group.get("Keys")[1:2] != [self.region]:
                        continue
                    key = group.get("Keys")[0]
                    if key in unuse_group:
                        continue
                    amt = group.get("Metrics").get("UnblendedCost").get("Amount")
                    if float(amt) == 0:
                        continue                    

                    if key in results:
                        results[key] = results[key] + float(amt)
                    else:
                        results[key] = float(amt)
        
        return results
    
    def setRDSChartData(self):
        chart_data = {}
        service_result = self.getRDSCost("SERVICE")
        if service_result:
            chart_data['RDS Price'] = service_result

        instance_type_result = self.getRDSCost("INSTANCE_TYPE",["NoInstanceType"])
        if instance_type_result:
            chart_data['RDS Price per Instance Type'] = instance_type_result

        engine_result = self.getRDSCost("DATABASE_ENGINE",["NoDatabaseEngine"])
        if engine_result:
            chart_data['RDS Price per Engine'] = engine_result

        deploy_option_result = self.getRDSCost("DEPLOYMENT_OPTION",["NoDeploymentOption"])
        if deploy_option_result:
            chart_data['RDS Price per Deployment Option'] = deploy_option_result
        
        self.setChartData(chart_data)

        return

    SG_UNKNOWN_ID_ERRORS = ('InvalidGroup.NotFound', 'InvalidGroupId.Malformed')

    def _describeSecurityGroups(self, sgIds):
        """{GroupId: detail} for sgIds, batched 200 per call. One unknown id
        (deleted SG, InvalidGroup.NotFound) fails the whole batch call, so on
        a ClientError that chunk is retried one id at a time and ids that
        still fail are left out; the caller skips them."""
        out = {}
        CHUNK = 200
        for i in range(0, len(sgIds), CHUNK):
            chunk = sgIds[i:i + CHUNK]
            try:
                groups = self.ec2Client.describe_security_groups(GroupIds=chunk).get('SecurityGroups', [])
            except botocore.exceptions.ClientError as e:
                groups = []
                code = e.response.get('Error', {}).get('Code')
                ## Only an unknown id is worth one call per id; AccessDenied or
                ## throttling would fail the same way 200 more times.
                if code not in self.SG_UNKNOWN_ID_ERRORS:
                    _warn("describe_security_groups: {}, {} RDS security group(s) skipped".format(code, len(chunk)))
                    continue
                for sgId in chunk:
                    try:
                        groups.extend(self.ec2Client.describe_security_groups(GroupIds=[sgId]).get('SecurityGroups', []))
                    except botocore.exceptions.ClientError as e:
                        _warn("describe_security_groups({}): {}".format(sgId, e.response.get('Error', {}).get('Code')))
            for sgDetail in groups:
                out[sgDetail['GroupId']] = sgDetail
        return out
    
    def advise(self):
        objs = {}
        instances = self.getResources()
        securityGroupArr = {}
        
        clusters = self.getClusters()

        groupedResources = instances + clusters

        # Sources whose public snapshots RdsCommon._checkPublicSnapshot
        # (SnapshotRDSIsPublic) evaluates in this scan; RdsSnapshot does not
        # report those public snapshots a second time.
        # Only when that check is part of this run (--rules can exclude it).
        publicCoveredInstances = set()
        publicCoveredClusters = set()
        rules = Config.get(self.RULESPREFIX, []) or []
        publicCheckRuns = not rules or 'publicsnapshot' in rules
        
        for instance in groupedResources:
            dbKey = 'DBClusterIdentifier'
            dbInfo = 'Cluster'
            if 'DBInstanceIdentifier' in instance:
                dbInfo = 'Instance'
                dbKey = 'DBInstanceIdentifier'
            
            _pi('RDS', '{}::{}'.format(dbInfo, instance[dbKey]))
            
            if 'VpcSecurityGroups' in instance:
                for sg in instance['VpcSecurityGroups']:
                    if 'Status' in sg and (sg['Status'] == 'active' or sg['Status'] == 'adding'):
                        if sg['VpcSecurityGroupId'] in securityGroupArr:
                            securityGroupArr[sg['VpcSecurityGroupId']].append(instance[dbKey])
                        else:
                            securityGroupArr[sg['VpcSecurityGroupId']] = [instance[dbKey]]
                
            engine = instance['Engine']
            
            # grouping mssql versions together
            if engine.find('sqlserver') != -1:
                engine = 'sqlserver'
            
            if engine not in self.engineDriver:
                _warn("{}, unsupported RDS Engine: [{}]".format(instance[dbKey], engine))
                continue
            
            driver_ = self.engineDriver[engine]
            driver = 'Rds' + driver_
            if driver in globals():
                obj = globals()[driver](instance, self.rdsClient, self.ctClient, self.cwClient)
                obj.setEngine(engine)
                obj.run(self.__class__)

                ## Only a source on which SnapshotRDSIsPublic actually FAILED is
                ## covered: when that check errored (throttling, access
                ## denied) or did not see the snapshot, RdsSnapshot reports
                ## the public snapshot itself instead of hiding it.
                publicResult = (obj.results.get('SnapshotRDSIsPublic') or [None])[0]
                if publicCheckRuns and publicResult == -1:
                    if engine.startswith('aurora'):
                        if instance.get('DBClusterIdentifier'):
                            publicCoveredClusters.add(instance['DBClusterIdentifier'])
                    elif instance.get('DBInstanceIdentifier'):
                        publicCoveredInstances.add(instance['DBInstanceIdentifier'])
                
                objs[instance['Engine'] + '::' + dbInfo + '=' + instance[dbKey]] = obj.getInfo()
                del obj
        
        # Batch-fetch every distinct SG's detail in one (or a few, chunked)
        # describe_security_groups call(s) instead of one call per SG.
        sgDetailByGroupId = self._describeSecurityGroups(list(securityGroupArr.keys()))

        for sg, rdsList in securityGroupArr.items():
            if sg not in sgDetailByGroupId:
                _warn("RDS security group {} not found, skipped (used by: {})".format(sg, ', '.join(rdsList)))
                continue
            _pi('RDS-SG', sg)
            sgSettings = [sgDetailByGroupId[sg]] if sg in sgDetailByGroupId else None
            obj = RdsSecurityGroup(sg, self.ec2Client, rdsList, sgSettings)
            obj.run(self.__class__)
            objs['RDS_SG::' + sg] = obj.getInfo()
            del obj

        snapshots = self.getManualSnapshots()
        if snapshots:
            accountId = (Config.get('stsInfo', {}) or {}).get('Account')
            orgAccounts = self.getOrgAccounts(accountId)
            for snap, isClusterSnap in snapshots:
                obj = RdsSnapshot(snap, isClusterSnap, self.rdsClient, accountId, orgAccounts,
                                  publicCoveredInstances, publicCoveredClusters)
                _pi('RDS-Snapshot', obj._resourceName)
                obj.run(self.__class__)
                objs[('ClusterSnapshot::' if isClusterSnap else 'Snapshot::') + obj._resourceName] = obj.getInfo()
                del obj

        self.getSecrets()
        for secret in self.secrets:
            _pi('SecretsManager', secret['Name'])
            obj = RdsSecretsManager(secret, self.smClient, self.ctClient)
            obj.run(self.__class__)
            
            objs['SecretsManager::'+ secret['Name']] = obj.getInfo()
            del obj
        
        obj = RdsSecretsVsDB(len(self.secrets), len(instances))
        obj.run(self.__class__)
        objs['SecretsRDS::General'] = obj.getInfo()
        del obj
        
        ## Set RDS CO Chart
        self.setRDSChartData()

        return objs
    
if __name__ == "__main__":
    Config.init()
    o = Rds('ap-southeast-1')
    out = o.advise()
