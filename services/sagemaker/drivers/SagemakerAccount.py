from services.Evaluator import Evaluator


class SagemakerAccount(Evaluator):
    """
    Region-level SageMaker checks, built from the signals Sagemaker.getRegionResources()
    gathers. A signal is None when the check is out of scope in this region
    (no endpoints for Model Monitor; no models or training jobs for Registry
    and Clarify), and then no result is written.
    - ModelMonitorNotScheduled (Prowler sagemaker_models_monitor_enabled)
    - ModelRegistryNoApprovedModel (Prowler sagemaker_models_registry_in_use)
    - ClarifyNotUsed (Prowler sagemaker_clarify_exists)
    """

    def __init__(self, signals):
        super().__init__()
        self.signals = signals or {}
        self._resourceName = 'SageMaker::Account'
        self.init()

    def _checkModelMonitorNotScheduled(self):
        key = 'ModelMonitorNotScheduled'
        sig = self.signals.get('monitoring')
        if sig is None:
            return
        if 'error' in sig:
            self.results[key] = [0, f"Unable to evaluate ({sig['error']})"]
        elif sig.get('scheduled'):
            self.results[key] = [1, f"Monitoring schedule {sig['scheduled']} is Scheduled"]
        elif sig.get('hasSchedules'):
            self.results[key] = [-1, 'Monitoring schedules exist but none is in Scheduled status']
        else:
            self.results[key] = [-1, 'Endpoints exist but no Model Monitor schedule is set up']

    def _checkModelRegistryNoApprovedModel(self):
        key = 'ModelRegistryNoApprovedModel'
        sig = self.signals.get('registry')
        if sig is None:
            return
        if 'error' in sig:
            self.results[key] = [0, f"Unable to evaluate ({sig['error']})"]
        elif sig.get('approved'):
            self.results[key] = [1, f"Approved model package in group {sig['approved']}"]
        elif sig.get('truncated'):
            self.results[key] = [0, f"No approved package in the first {sig['groups']} model package groups"]
        elif sig.get('groups'):
            self.results[key] = [-1, f"{sig['groups']} model package group(s), none with an approved package"]
        else:
            self.results[key] = [-1, 'Models are built but the Model Registry has no model package groups']

    def _checkClarifyNotUsed(self):
        key = 'ClarifyNotUsed'
        sig = self.signals.get('clarify')
        if sig is None:
            return
        if 'error' in sig:
            self.results[key] = [0, f"Unable to evaluate ({sig['error']})"]
        elif sig.get('job'):
            self.results[key] = [1, f"Clarify processing job: {sig['job']}"]
        else:
            scope = f"the {sig.get('scanned', 0)} most recent processing jobs" if sig.get('truncated') \
                else 'processing jobs'
            self.results[key] = [-1, f"No SageMaker Clarify job in {scope}"]
