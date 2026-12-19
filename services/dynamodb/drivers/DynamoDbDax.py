from services.Evaluator import Evaluator


class DynamoDbDax(Evaluator):
    """Checks for one DynamoDB Accelerator (DAX) cluster (data from dax:DescribeClusters)."""

    def __init__(self, cluster):
        super().__init__()
        self.cluster = cluster
        self._resourceName = cluster.get('ClusterName', 'unknown')
        self.init()

    def _checkDaxEncryptionAtRestDisabled(self):
        # Prowler dynamodb_accelerator_cluster_encryption_enabled
        status = (self.cluster.get('SSEDescription') or {}).get('Status')
        if status == 'ENABLED':
            self.results['daxEncryptionAtRestDisabled'] = [1, 'SSE ENABLED']
        else:
            self.results['daxEncryptionAtRestDisabled'] = [-1, 'SSE ' + (status or 'not configured')]

    def _checkDaxEncryptionInTransitDisabled(self):
        # Prowler dynamodb_accelerator_cluster_in_transit_encryption_enabled
        enc = self.cluster.get('ClusterEndpointEncryptionType') or 'NONE'
        self.results['daxEncryptionInTransitDisabled'] = [1 if enc == 'TLS' else -1, 'Endpoint encryption ' + enc]

    def _checkDaxSingleAz(self):
        # Prowler dynamodb_accelerator_cluster_multi_az
        azs = sorted({n.get('AvailabilityZone') for n in self.cluster.get('Nodes') or [] if n.get('AvailabilityZone')})
        if len(azs) > 1:
            self.results['daxSingleAz'] = [1, ', '.join(azs)]
        else:
            self.results['daxSingleAz'] = [-1, 'Nodes in {} AZ(s): {}'.format(len(azs), ', '.join(azs) or 'none')]
