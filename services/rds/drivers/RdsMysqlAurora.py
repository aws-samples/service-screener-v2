
from .RdsMysql import RdsMysql

class RdsMysqlAurora(RdsMysql):
    def __init__(self, db, rdsClient, ctClient, cwClient):
        super().__init__(db, rdsClient, ctClient, cwClient)
        self.loadParameterInfo()
        
    def _checkAuroraStorage64TBLimit(self):
        if self.isCluster == False:
            return
        
        engVersion = self.db['EngineVersion']
        info = engVersion.split('.')
        sz = len(info)
        
        majorV = int(info[(sz-3)])
        minorV = int(info[(sz-2)])
        if majorV > 2:
            return
        
        needFlag = False
        if majorV < 2:
            needFlag = True
        elif majorV == 2 and minorV < 9:
            needFlag = True
                    
        if needFlag:
            self.results['AuroraStorage64TBLimit'] = [-1, engVersion]

    def _checkAuroraBacktrackDisabled(self):
        # Prowler rds_cluster_backtrack_enabled. Backtrack is not supported on
        # Aurora Serverless v1, global database members or cross-Region replicas,
        # so those clusters are skipped.
        if self.isCluster == False:
            return
        if self.db.get('EngineMode', 'provisioned') != 'provisioned':
            return
        if self.db.get('GlobalClusterIdentifier') or self.db.get('ReplicationSourceIdentifier'):
            return
        window = self.db.get('BacktrackWindow') or 0
        if window > 0:
            self.results['auroraBacktrackDisabled'] = [1, 'BacktrackWindow={}s'.format(window)]
        else:
            self.results['auroraBacktrackDisabled'] = [-1, 'Backtrack not enabled']