from services.Evaluator import Evaluator


class FeatureGroupDriver(Evaluator):
    """
    SageMaker Feature Store feature group checks:
    - FeatureGroupOfflineStoreNoCmk
      (Prowler sagemaker_feature_group_offline_store_encrypted_with_cmk)

    `featureGroup` is a describe_feature_group response. Groups without an
    offline store are not in scope.
    """

    def __init__(self, featureGroup, sagemakerClient):
        super().__init__()
        self.featureGroup = featureGroup
        self.sagemakerClient = sagemakerClient

        self._resourceName = f"FeatureGroup::{featureGroup['FeatureGroupName']}"
        self.init()

        self.addII('featureGroupName', featureGroup['FeatureGroupName'])
        self.addII('featureGroupArn', featureGroup.get('FeatureGroupArn', 'N/A'))
        self.addII('offlineStore', 'Yes' if featureGroup.get('OfflineStoreConfig') else 'No')
        self.addII('onlineStore', 'Yes' if featureGroup.get('OnlineStoreConfig') else 'No')

    def _checkFeatureGroupOfflineStoreNoCmk(self):
        offline = self.featureGroup.get('OfflineStoreConfig')
        if not offline:
            return  # no offline store: nothing to encrypt
        kmsKeyId = (offline.get('S3StorageConfig') or {}).get('KmsKeyId')
        if kmsKeyId:
            self.results['FeatureGroupOfflineStoreNoCmk'] = [1, f'Offline store KMS key: {kmsKeyId}']
        else:
            self.results['FeatureGroupOfflineStoreNoCmk'] = [
                -1, 'Offline store is not encrypted with a customer-managed KMS key']
