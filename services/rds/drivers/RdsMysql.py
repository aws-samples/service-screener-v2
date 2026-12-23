from .RdsCommon import RdsCommon

class RdsMysql(RdsCommon):
    def __init__(self, db, rdsClient, ctClient, cwClient):
        super().__init__(db, rdsClient, ctClient, cwClient)
        self.loadParameterInfo()
        
    def _checkEnableLogs(self):
        # MYSQL__LogsGeneral: general query log turned on (logs every statement).
        # Missing CloudWatch error/audit log exports used to be reported here
        # (under the wrong key; the MYSQL__LogsErrorEnable branch was
        # unreachable). That finding is now rdsLogExportsDisabled in RdsCommon,
        # covering every engine, so it is not duplicated here.
        generalLog = self.dbParams.get('general_log', None)
        if str(generalLog).strip().lower() in ('1', 'on', 'true'):
            self.results['MYSQL__LogsGeneral'] = [-1, 'general_log=' + str(generalLog)]
    
    # Todo: 
    # https://aws.amazon.com/blogs/database/best-practices-for-configuring-parameters-for-amazon-rds-for-mysql-part-2-parameters-related-to-replication/
    # https://aws.amazon.com/blogs/database/best-practices-for-configuring-parameters-for-amazon-rds-for-mysql-part-1-parameters-related-to-performance/
    def _checkParamSyncBinLog(self):
        sync_binLog = self.dbParams.get('sync_binlog', False)
        if sync_binLog != "1":
            self.results['MYSQL__param_syncBinLog'] = [-1, 'null' if sync_binLog is False else sync_binLog]
    
    def _checkParamInnoDbFlushTrxCommit(self):
        flushCommit = self.dbParams.get('innodb_flush_log_at_trx_commit', False)
        if flushCommit in (False, '0', '2', 0, 2):
            self.results['MYSQL__param_innodbFlushTrxCommit'] = [-1, 'null' if flushCommit is False else flushCommit]
    
    def _checkParamPerfSchema(self):
        ps = self.dbParams.get('performance_schema', False)
        if ps in (False, '0', 0):
            self.results['MYSQL__PerfSchema'] = [-1, ps]
            
    def _checkParamQueryCacheType(self):
        tt = self.dbParams.get('query_cache_type', None)
        if tt in [None, 'off', '0']:
            if self.engine == 'aurora-mysql':
                self.results['MYSQLA__paramQueryCacheType'] = [-1, tt]
        else:
            if self.engine == 'mysql':
                self.results['MYSQL__paramQueryCacheType'] = [-1, tt]

    def _checkParamAuroraLabMode(self):
        lm = self.dbParams.get('aurora_lab_mode', None)
        if lm in (True, '1', 1, 'on'):
            self.results['MYSQLA__paramAuroraLabMode'] = [-1, lm]
            
    def _checkParamInnodbStats(self):
        innodbStats = self.dbParams.get('innodb_stats_persistent', None)
        if innodbStats in (None,  'OFF', 0, '0'):
            self.results['MYSQL__parammInnodbStatsPersistent'] = [-1, innodbStats]
    
    def _checkParamAutoCommit(self):
        ac = self.dbParams.get('autocommit', None)
        if ac in (None,  'OFF', 0, '0'):
            self.results['MYSQL__parammAutoCommit'] = [-1, ac]
            
    def _checkParamInnodbSettings(self):
        cb = self.dbParams.get('innodb_change_buffering', False)
        if not cb in ('False', 'off', 0):
            self.results['MYSQL__innodb_change_buffering'] = [-1, "Configured: {}, Recommended: {}".format(cb, 0)]
            
        # aws-samples#218: dbParams holds only values set in the parameter group.
        # Unset means the engine default (MySQL -1 = auto-sized, at least 300;
        # MariaDB 2000), and RDS also allows -1 or a {formula}. None of these is
        # low, so only a whole number from 0 to 64 is flagged.
        try:
            of = int(str(self.dbParams.get('innodb_open_files', '')).strip())
        except ValueError:
            of = None
        if of is not None and 0 <= of < 65:
            self.results['MYSQL__innodb_open_files'] = [-1, "Configured: {}, Recommended: {}".format(of, 65)]