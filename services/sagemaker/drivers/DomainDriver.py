from services.Evaluator import Evaluator


class DomainDriver(Evaluator):
    """
    SageMaker AI domain checks:
    - DomainSsoNotConfigured (Prowler sagemaker_domain_sso_configured)

    `domain` is a describe_domain response.
    """

    def __init__(self, domain, sagemakerClient):
        super().__init__()
        self.domain = domain
        self.sagemakerClient = sagemakerClient

        name = domain.get('DomainName') or domain['DomainId']
        self._resourceName = f"Domain::{name}"
        self.init()

        self.addII('domainName', name)
        self.addII('domainId', domain.get('DomainId', 'N/A'))
        self.addII('domainArn', domain.get('DomainArn', 'N/A'))
        self.addII('authMode', domain.get('AuthMode', 'N/A'))

    def _checkDomainSsoNotConfigured(self):
        mode = self.domain.get('AuthMode')
        if mode == 'SSO':
            if (self.domain.get('SingleSignOnManagedApplicationInstanceId')
                    or self.domain.get('SingleSignOnApplicationArn')):
                self.results['DomainSsoNotConfigured'] = [1, 'SSO auth with IAM Identity Center']
            else:
                self.results['DomainSsoNotConfigured'] = [
                    -1, 'AuthMode is SSO but no IAM Identity Center application is linked']
        else:
            self.results['DomainSsoNotConfigured'] = [-1, f"AuthMode is {mode or 'unknown'}, not SSO"]
