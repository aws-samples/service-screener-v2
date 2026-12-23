import datetime
from dateutil.tz import tzlocal

from utils import PolicyPrincipal
from .IamCommon import IamCommon
from . import IamPolicyHelpers
import botocore
from utils.Tools import _warn

from .IamTrust import crossAccountTrusts, isAdminLevelDocument, parseDocument
from . import IamProwlerGap as Gap

class IamRole(IamCommon):
    MAXSESSIONDURATION = 3600
    MAXROLENOTUSEDDAYS = 14
    def __init__(self, role, iamClient, authDetails=None, policyDocumentMap=None, roleLastUsedCache=None, trustContext=None):
        super().__init__()
        self.role = role
        self.iamClient = iamClient
        self._configPrefix = 'iam::role::'
        self._authDetails = authDetails
        self._policyDocumentMap = policyDocumentMap or {}
        self._roleLastUsedCache = roleLastUsedCache
        self._trustContext = trustContext

        self._resourceName = self.role['RoleName']

        self.init()
        self._enrichRoleDetail()

    def _enrichRoleDetail(self):
        """Ensure RoleLastUsed is populated, using prefetched data, a persistent
        cross-run cache, or the get_role() API as a last resort."""
        if 'RoleLastUsed' in self.role:
            return

        # A role younger than MAXROLENOTUSEDDAYS can't trigger the age-based
        # unusedRole flag regardless of RoleLastUsed, so there's nothing this
        # call could change for it - skip it and the cache entirely.
        roleAgeDays = (datetime.datetime.today().date() - self.role['CreateDate'].date()).days
        if roleAgeDays <= self.MAXROLENOTUSEDDAYS:
            self.role['RoleLastUsed'] = {}
            return

        roleName = self.role['RoleName']
        if self._roleLastUsedCache is not None and roleName in self._roleLastUsedCache:
            self.role['RoleLastUsed'] = self._roleLastUsedCache[roleName]
            return

        # Cache miss / no cache - fall back to the API.
        result = self.iamClient.get_role(RoleName=roleName)
        roleLastUsed = result.get('Role', {}).get('RoleLastUsed', {})
        self.role['RoleLastUsed'] = roleLastUsed

        if self._roleLastUsedCache is not None:
            self._roleLastUsedCache[roleName] = roleLastUsed
        
    def _checkCompromisedKeyQuarantined(self):
        self._evaluateQuarantine('Role', self.role['RoleName'])

    def _checkRoleOldAge(self):
        now = datetime.datetime.today().date()
        
        if not self.role['RoleLastUsed'] or not self.role['RoleLastUsed'].get('LastUsedDate'):
            cdate = self.role['CreateDate'].date()
            diff = now - cdate
            days = diff.days
            
            if days > self.MAXROLENOTUSEDDAYS:
                self.results['unusedRole'] = [-1, "<b>{}</b> days passed".format(days)]
                
            return
        
        lastDate = self.role['RoleLastUsed']['LastUsedDate'].date()
        diff = now - lastDate
        days = diff.days
        
        if days > 30:
            self.results['unusedRole'] = [-1, "{} days".format(days)]
    
    def _checkLongSessionDuration(self):
        if self.role.get('MaxSessionDuration', self.MAXSESSIONDURATION) > self.MAXSESSIONDURATION:
            self.results['roleLongSession'] = [-1, self.role['MaxSessionDuration']]
            
    def _checkRolePolicy(self):
        role = self.role['RoleName']
        
        # Use prefetched data if available
        if 'AttachedManagedPolicies' in self.role:
            policies = self.role['AttachedManagedPolicies']
            self.evaluateManagePolicy(policies, self._policyDocumentMap)
            
            inlinePolicies = self.role.get('RolePolicyList', [])
            if inlinePolicies:
                self.evaluateInlinePolicyFromDocs(inlinePolicies)
        else:
            # Fallback to API calls
            # First pages of the paginators shared with _adminLevelPolicies() (same requests).
            resp = next(self._pages(self.iamClient, 'list_attached_role_policies', RoleName=role))
            policies = resp.get('AttachedPolicies')
            self.evaluateManagePolicy(policies)
            
            resp = next(self._pages(self.iamClient, 'list_role_policies', RoleName=role))
            inlinePolicies = resp.get('PolicyNames')
            self.evaluateInlinePolicy(inlinePolicies, role, 'role')

    def _trustPolicy(self):
        return self.role.get('AssumeRolePolicyDocument')

    def _checkIamRoleTrustPublicPrincipal(self):
        """Trust policy allows sts:AssumeRole to any AWS principal without a
        scoping condition (aws:PrincipalOrgID / PrincipalAccount / PrincipalArn
        / SourceAccount / SourceArn ...)."""
        doc = self._trustPolicy()
        if PolicyPrincipal.parsePolicy(doc) is None:
            self.results['iamRoleTrustPublicPrincipal'] = [0, 'Unable to evaluate (trust policy not readable)']
            return
        public = IamPolicyHelpers.trustAllowsAnyPrincipal(doc)
        if public:
            self.results['iamRoleTrustPublicPrincipal'] = [-1, 'Any AWS principal can assume this role: ' + ', '.join(public)]
        else:
            self.results['iamRoleTrustPublicPrincipal'] = [1, 'Trust policy restricted to specific principals']

    def _checkOidcRoleTrustNoSubjectCondition(self):
        """Role trusting an IAM OIDC provider must pin the token's sub claim to
        the caller's own org/repo/project/namespace."""
        doc = self._trustPolicy()
        if PolicyPrincipal.parsePolicy(doc) is None:
            return
        findings, notes = IamPolicyHelpers.evaluateOidcTrust(doc)
        if findings is None:
            return
        if findings:
            self.results['oidcRoleTrustNoSubjectCondition'] = [-1, '<br>'.join(findings + notes)]
        elif notes:
            self.results['oidcRoleTrustNoSubjectCondition'] = [0, '<br>'.join(notes)]
        else:
            self.results['oidcRoleTrustNoSubjectCondition'] = [1, 'sub condition pins the caller identity']

    # ------------------------------------------------------------------ #
    # Third-party (outside the organization) trust checks (WAFS2027).
    # Roles with no cross-account trust get no result. When the org account
    # list is unreadable a trusted account cannot be told apart from an
    # intra-org account, so the result is [0, ...] - never a FAIL.
    # ------------------------------------------------------------------ #
    ADMIN_MANAGED_POLICY_NAMES = {'AdministratorAccess', 'IAMFullAccess'}

    def _thirdPartyTrusts(self):
        if self._trustContext is None:
            return None
        return crossAccountTrusts(self.role.get('AssumeRolePolicyDocument'), self._trustContext)

    def _unknownNote(self, accounts):
        reason = (self._trustContext or {}).get('reason') or 'organization account list not readable'
        return 'Trusts account(s) {} that may be outside the organization; unable to classify ({})'.format(
            ', '.join(sorted(accounts)), reason)

    def _checkThirdPartyRoleNoExternalId(self):
        key = 'thirdPartyRoleNoExternalId'
        trusts = self._thirdPartyTrusts()
        if not trusts:
            return
        bad, unknown, ok = [], set(), []
        for t in trusts:
            if t['orgConditioned'] or t['externalIdWeakness'] is None:
                ok.append(t['account'])
                continue
            if t['class'] == 'unknown':
                unknown.add(t['account'])
            else:
                bad.append('{}: {}'.format(t['account'], t['externalIdWeakness']))
        if bad:
            self.results[key] = [-1, 'External account trust without a strong sts:ExternalId:<br>' + '<br>'.join(bad)]
        elif unknown:
            self.results[key] = [0, self._unknownNote(unknown)]
        else:
            self.results[key] = [1, 'Cross-account trust(s) to {} require a strong sts:ExternalId or aws:PrincipalOrgID'.format(
                ', '.join(sorted(set(ok))))]

    def _adminLevelPolicies(self):
        """(names, errors) of attached/inline policies granting admin-level access."""
        found, errors = [], []
        attached = self.role.get('AttachedManagedPolicies')
        inline = self.role.get('RolePolicyList')
        try:
            if attached is None:
                attached = []
                for page in self._pages(self.iamClient, 'list_attached_role_policies', RoleName=self.role['RoleName']):
                    attached.extend(page.get('AttachedPolicies', []))
            for p in attached:
                if p.get('PolicyName') in self.ADMIN_MANAGED_POLICY_NAMES:
                    found.append(p['PolicyName'])
                    continue
                doc = self._policyDocumentMap.get(p.get('PolicyArn'))
                if doc is None:
                    pol = self._iamPolicy(p['PolicyArn'])['Policy']
                    doc = (self._iamPolicyVersion(p['PolicyArn'], pol['DefaultVersionId']).get('PolicyVersion') or {}).get('Document')
                # A version with no Document (seen on the AWS Emulator) is skipped, as in IamCommon.
                if not doc:
                    _warn('IAM policy {} has no Document, skipped'.format(p['PolicyArn']))
                    continue
                if isAdminLevelDocument(parseDocument(doc)):
                    found.append(p['PolicyName'])
            if inline is None:
                inline = []
                for page in self._pages(self.iamClient, 'list_role_policies', RoleName=self.role['RoleName']):
                    for name in page.get('PolicyNames', []):
                        doc = self._inlinePolicy('role', self.role['RoleName'], name)['PolicyDocument']
                        inline.append({'PolicyName': name, 'PolicyDocument': doc})
            for p in inline:
                if isAdminLevelDocument(parseDocument(p.get('PolicyDocument'))):
                    found.append('{} (inline)'.format(p.get('PolicyName')))
        except botocore.exceptions.ClientError as e:
            errors.append(e.response['Error']['Code'])
        return found, errors

    def _checkThirdPartyRoleOverprivileged(self):
        key = 'thirdPartyRoleOverprivileged'
        trusts = self._thirdPartyTrusts()
        if not trusts:
            return
        # aws:PrincipalOrgID-conditioned trusts only admit org principals.
        external = sorted({t['account'] for t in trusts if t['class'] == 'external' and not t['orgConditioned']})
        unknown = sorted({t['account'] for t in trusts if t['class'] == 'unknown' and not t['orgConditioned']})
        admin, errors = self._adminLevelPolicies()
        if admin and external:
            self.results[key] = [-1, 'Role trusted by external account(s) {} has admin-level permissions: {}'.format(
                ', '.join(external), ', '.join(admin))]
        elif errors:
            self.results[key] = [0, 'Unable to evaluate ({})'.format(errors[0])]
        elif admin and unknown:
            self.results[key] = [0, self._unknownNote(unknown) + '; role has admin-level permissions: {}'.format(', '.join(admin))]
        elif admin:
            # Every cross-account trust is restricted by aws:PrincipalOrgID.
            self.results[key] = [1, 'Admin-level role is not trusted by accounts outside the organization']
        else:
            self.results[key] = [1, 'No AdministratorAccess, *:* or iam:* permissions']

    # ------------------------------------------------------------------ #
    # Prowler gap (lane L3): trust scoping and broad AWS-managed policies.
    # Data comes from get_account_authorization_details (already fetched);
    # the list_* / get_* fallbacks are the reads _checkRolePolicy uses.
    # ------------------------------------------------------------------ #
    def _attachedPolicies(self):
        attached = self.role.get('AttachedManagedPolicies')
        if attached is None:
            attached = []
            for page in self._pages(self.iamClient, 'list_attached_role_policies', RoleName=self.role['RoleName']):
                attached.extend(page.get('AttachedPolicies', []))
        return attached

    def _hasAwsManaged(self, names):
        try:
            attached = self._attachedPolicies()
        except botocore.exceptions.ClientError as e:
            return None, e.response['Error']['Code']
        found = sorted({p.get('PolicyArn', '').rsplit('/', 1)[-1] for p in attached
                        if Gap.isAwsManagedArn(p.get('PolicyArn')) and p.get('PolicyArn', '').rsplit('/', 1)[-1] in names})
        return found, None

    def _rolePolicyDocs(self):
        """(docs, unresolved) for the role's attached and inline policies."""
        docs, unresolved = [], []
        try:
            for p in self._attachedPolicies():
                arn = p.get('PolicyArn')
                doc = self._policyDocumentMap.get(arn)
                if doc is None:
                    try:
                        pol = self._iamPolicy(arn)['Policy']
                        doc = self._iamPolicyVersion(arn, pol['DefaultVersionId'])['PolicyVersion']['Document']
                    except (botocore.exceptions.ClientError, KeyError):
                        unresolved.append(p.get('PolicyName') or arn)
                        continue
                docs.append(doc)
            inline = self.role.get('RolePolicyList')
            if inline is None:
                inline = []
                for page in self._pages(self.iamClient, 'list_role_policies', RoleName=self.role['RoleName']):
                    for name in page.get('PolicyNames', []):
                        inline.append({'PolicyName': name,
                                       'PolicyDocument': self._inlinePolicy('role', self.role['RoleName'], name)['PolicyDocument']})
            docs.extend(p.get('PolicyDocument') for p in inline)
        except botocore.exceptions.ClientError as e:
            unresolved.append(e.response['Error']['Code'])
        return docs, unresolved

    def _isServiceRole(self):
        return Gap.isServiceRole(self._trustPolicy())

    def _checkRoleConfusedDeputy(self):
        """Prowler iam_role_cross_service_confused_deputy_prevention: a
        service role trusting an AWS service principal without a condition
        on the calling account / source (aws:SourceAccount, aws:SourceArn,
        aws:SourceOrgID ...). Only principals in
        Gap.SOURCE_KEY_TRUST_SERVICES are judged (services whose docs show the
        keys in a role trust policy); Lambda / EC2 roles are not reported.
        Secrets Manager and EKS are exempt (they only act in the role's own
        account). Service-linked roles are not scanned."""
        if not self._isServiceRole() or not Gap.hasScopableServiceTrust(self._trustPolicy()):
            return
        found = Gap.confusedDeputyStatements(self._trustPolicy())
        if found:
            self.results['roleConfusedDeputy'] = [-1, 'Service principal(s) without aws:SourceAccount / aws:SourceArn condition: ' + ', '.join(found)]
        else:
            self.results['roleConfusedDeputy'] = [1, 'Service trust restricted by a source condition']

    def _checkRoleServiceTrustSourceNotScoped(self):
        """Prowler iam_role_service_trust_restricts_source_to_account: a
        service-principal trust statement that has a condition, but no
        condition pins aws:SourceAccount to an account ID, aws:SourceArn to
        an ARN with an account, or aws:SourceOrgID / aws:SourceOrgPaths."""
        status = Gap.serviceTrustSourceScope(self._trustPolicy())
        key = 'roleServiceTrustSourceNotScoped'
        if status is None:
            return
        if status == 'manual':
            self.results[key] = [0, 'Trust policy uses NotAction in an Allow statement; review manually']
        elif status == 'fail':
            self.results[key] = [-1, 'Service principal trust does not pin aws:SourceAccount / aws:SourceArn (with account) / aws:SourceOrgID']
        elif status == 'pass-org':
            self.results[key] = [1, 'Service principal trust pinned to an organization (any account in it)']
        else:
            self.results[key] = [1, 'Service principal trust pinned to specific account(s)']

    def _awsManagedRule(self, key, names, skipServiceRole):
        if skipServiceRole and self._isServiceRole():
            return
        found, err = self._hasAwsManaged(names)
        if err:
            self.results[key] = [0, 'Unable to evaluate ({})'.format(err)]
        elif found:
            self.results[key] = [-1, ', '.join(found)]
        else:
            self.results[key] = [1, 'Not attached']

    def _checkRoleBedrockFullAccess(self):
        """Prowler bedrock_full_access_policy_attached (service roles skipped)."""
        self._awsManagedRule('roleBedrockFullAccess', ('AmazonBedrockFullAccess',), True)

    def _checkRoleSageMakerFullAccess(self):
        """Prowler sagemaker_full_access_policy_attached (only service-linked
        roles are skipped: SageMaker execution roles are in scope)."""
        self._awsManagedRule('roleSageMakerFullAccess', ('AmazonSageMakerFullAccess',), False)

    def _checkRoleAgentCoreFullAccess(self):
        """Prowler bedrockagentcore_full_access_policy_attached (service roles skipped)."""
        self._awsManagedRule('roleAgentCoreFullAccess', ('BedrockAgentCoreFullAccess', 'AgentRegistryFullAccess'), True)

    def _checkRoleAgentCorePaymentNoSeparation(self):
        """Prowler bedrockagentcore_payments_process_payment_role_separation:
        one role allows both CreatePaymentSession and ProcessPayment. Service
        roles and roles granting neither action get no result."""
        if self._isServiceRole():
            return
        docs, unresolved = self._rolePolicyDocs()
        granted = Gap.grantedPaymentActions(docs)
        both = len(granted) == len(Gap.PAYMENT_ACTIONS)
        if not granted or (unresolved and not both):
            return
        if both:
            self.results['roleAgentCorePaymentNoSeparation'] = [-1, 'Allows both ' + ' and '.join(Gap.PAYMENT_ACTIONS)]
        else:
            self.results['roleAgentCorePaymentNoSeparation'] = [1, 'Allows only ' + granted[0]]
