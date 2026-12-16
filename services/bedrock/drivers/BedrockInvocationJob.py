from services.Evaluator import Evaluator


class BedrockInvocationJob(Evaluator):
    """
    Per model invocation (batch inference) job:
      bedrockInvocationJobOutputNoCMK
      (Prowler bedrock_model_invocation_job_output_encrypted_with_cmk).

    `job` is a list_model_invocation_jobs summary, which already carries
    outputDataConfig.
    """

    def __init__(self, job):
        super().__init__()
        self.job = job
        name = job.get('jobName') or job.get('jobArn', 'unknown')
        self._resourceName = name

        self.addII('jobName', name)
        self.addII('jobArn', job.get('jobArn', 'N/A'))
        self.addII('modelId', job.get('modelId', 'N/A'))
        self.addII('status', job.get('status', 'N/A'))

    def _checkBedrockInvocationJobOutputNoCMK(self):
        key = 'bedrockInvocationJobOutputNoCMK'
        out = self.job.get('outputDataConfig')
        if out is None:
            self.results[key] = [0, "Unable to evaluate (output configuration not returned)"]
            return
        s3 = out.get('s3OutputDataConfig') or {}
        kmsKey = s3.get('s3EncryptionKeyId')
        if kmsKey:
            self.results[key] = [1, f"S3 output KMS key: {kmsKey}"]
        else:
            self.results[key] = [-1, f"S3 output has no customer-managed KMS key ({s3.get('s3Uri', 'no S3 URI')})"]
