import json

from services.Evaluator import Evaluator


class DmsReplicationTask(Evaluator):
    """
    Checks for one AWS DMS replication task (raw describe_replication_tasks item).
    Reads the task's ReplicationTaskSettings JSON; no extra API calls.
    """

    ## Prowler MINIMUM_SEVERITY_LEVELS: LOGGER_SEVERITY_DEFAULT or more verbose.
    MIN_SEVERITY = {
        'LOGGER_SEVERITY_DEFAULT', 'LOGGER_SEVERITY_DEBUG', 'LOGGER_SEVERITY_DETAILED_DEBUG',
    }

    def __init__(self, task):
        super().__init__()
        self.task = task
        self._resourceName = task.get('ReplicationTaskIdentifier')

        self.addII('replicationTaskArn', task.get('ReplicationTaskArn', 'N/A'))
        self.addII('migrationType', task.get('MigrationType', 'N/A'))
        self.addII('sourceEndpointArn', task.get('SourceEndpointArn', 'N/A'))
        self.addII('targetEndpointArn', task.get('TargetEndpointArn', 'N/A'))

        self._logging = None
        raw = task.get('ReplicationTaskSettings')
        if raw:
            try:
                self._logging = (json.loads(raw) or {}).get('Logging') or {}
            except (TypeError, ValueError, AttributeError):
                self._logging = None

    def _evalLogging(self, key, components, label):
        if self._logging is None:
            self.results[key] = [0, 'Unable to evaluate (ReplicationTaskSettings not readable)']
            return
        if not self._logging.get('EnableLogging'):
            self.results[key] = [-1, f'Logging disabled (EnableLogging=false) for {label} events']
            return
        sev = {c.get('Id'): c.get('Severity') for c in self._logging.get('LogComponents', []) or []
               if isinstance(c, dict)}
        missing = [c for c in components if sev.get(c) not in self.MIN_SEVERITY]
        if missing:
            self.results[key] = [-1, f'Below default severity: {", ".join(missing)}']
        else:
            self.results[key] = [1, f'Logging enabled; {", ".join(components)} at default severity or higher']

    def _checkDmsReplicationTaskSourceLoggingDisabled(self):
        self._evalLogging('dmsReplicationTaskSourceLoggingDisabled', ('SOURCE_CAPTURE', 'SOURCE_UNLOAD'), 'source')

    def _checkDmsReplicationTaskTargetLoggingDisabled(self):
        self._evalLogging('dmsReplicationTaskTargetLoggingDisabled', ('TARGET_APPLY', 'TARGET_LOAD'), 'target')
