from services.Evaluator import Evaluator


class BedrockCustomModel(Evaluator):
    """
    Per custom (fine-tuned / distilled) model owned by the account:
      bedrockCustomModelNoCMK (Prowler bedrock_custom_model_encrypted_with_cmk).

    `model` is a get_custom_model response, or the list summary with
    `_detailMissing` set when the get call failed.
    """

    def __init__(self, model):
        super().__init__()
        self.model = model
        name = model.get('modelName') or model.get('modelArn', 'unknown')
        self._resourceName = name

        self.addII('modelName', name)
        self.addII('modelArn', model.get('modelArn', 'N/A'))
        self.addII('customizationType', model.get('customizationType', 'N/A'))
        self.addII('modelKmsKeyArn', model.get('modelKmsKeyArn', 'None'))

    def _checkBedrockCustomModelNoCMK(self):
        key = 'bedrockCustomModelNoCMK'
        if self.model.get('_detailMissing'):
            self.results[key] = [0, "Unable to evaluate (get_custom_model failed)"]
        elif self.model.get('modelKmsKeyArn'):
            self.results[key] = [1, f"CMK: {self.model['modelKmsKeyArn']}"]
        else:
            self.results[key] = [-1, "Custom model weights use an AWS-owned key, not a customer-managed KMS key"]
