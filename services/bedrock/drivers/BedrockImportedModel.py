from services.Evaluator import Evaluator


class BedrockImportedModel(Evaluator):
    """
    Per imported model (Custom Model Import):
      bedrockImportedModelNoCMK (Prowler bedrock_imported_model_encrypted_with_cmk).

    `model` is a get_imported_model response; models whose detail could not
    be read are not evaluated (same as Prowler).
    """

    def __init__(self, model):
        super().__init__()
        self.model = model
        name = model.get('modelName') or model.get('modelArn', 'unknown')
        self._resourceName = name

        self.addII('modelName', name)
        self.addII('modelArn', model.get('modelArn', 'N/A'))
        self.addII('modelArchitecture', model.get('modelArchitecture', 'N/A'))
        self.addII('modelKmsKeyArn', model.get('modelKmsKeyArn', 'None'))

    def _checkBedrockImportedModelNoCMK(self):
        key = 'bedrockImportedModelNoCMK'
        if self.model.get('modelKmsKeyArn'):
            self.results[key] = [1, f"CMK: {self.model['modelKmsKeyArn']}"]
        else:
            self.results[key] = [-1, "Imported model is not encrypted with a customer-managed KMS key"]
