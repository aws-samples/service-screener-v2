import botocore

from services.Evaluator import Evaluator


NOT_ADMIN_CODES = ('AccessDenied', 'AccessDeniedException', 'ResourceNotFoundException',
                   'InvalidOperationException')
INACTIVE_ROLE_STATUS = ('PENDING_DELETION', 'DELETING', 'DELETED')


def _errCode(e):
    if isinstance(e, botocore.exceptions.ClientError):
        return e.response.get('Error', {}).get('Code', 'Unknown')
    return type(e).__name__


class Wafv2Fms(Evaluator):
    """
    AWS Firewall Manager posture for the scanned region (read-only:
    fms.get_admin_account, fms.get_admin_scope, fms.list_policies).

    FMS policies are regional and only visible to a Firewall Manager
    administrator account. Tier-3 heuristic: FMS is optional (StackSets / LZA
    are valid alternatives), so a FAIL is raised only when get_admin_account
    confirms that THIS account is the (READY) FMS administrator and it has zero
    policies in the region. Every other situation is INFO:
      - no FMS administrator (ResourceNotFoundException) or another account is
        the administrator (e.g. scanning the Organizations management account)
        -> 'Not evaluable from member account'
      - administrator identity unreadable / scanned account id unknown ->
        never FAIL on an empty policy list
      - region outside the administrator's region scope (get_admin_scope)
        -> advisory only
    """

    def __init__(self, fmsClient, region, accountId):
        super().__init__()
        self.fms = fmsClient
        self.region = region
        self.accountId = accountId or ''
        self._resourceName = 'FirewallManager'
        self.addII('region', region)

    ## Read-once: both FMS checks need the administrator and the policy list.
    def _adminAccount(self):
        return self._memo('get_admin_account', lambda: self.fms.get_admin_account())

    def _policies(self):
        def load():
            out = []
            for page in self.fms.get_paginator('list_policies').paginate():
                out.extend(page.get('PolicyList', []) or [])
            return out
        return self._memo('list_policies', load)

    MAX_LISTED = 10

    def _checkFmsPolicyNonCompliant(self):
        """Prowler fms_policy_compliant: as the Firewall Manager administrator,
        every member account is compliant with every policy. Only a positive
        NON_COMPLIANT result fails; accounts not evaluated yet are not judged.
        Having no policy at all is fmsNoNetworkPolicies, not this check."""
        rk = 'fmsPolicyNonCompliant'
        try:
            adminAccount = self._adminAccount().get('AdminAccount')
        except Exception:
            return  # no administrator, or not readable from here
        if not adminAccount or not self.accountId or adminAccount != self.accountId:
            return
        try:
            policies = self._policies()
        except Exception as e:
            self.results[rk] = [0, f'Unable to evaluate ({_errCode(e)})']
            return
        if not policies:
            return

        bad, errors = [], []
        for p in policies:
            pid = p.get('PolicyId')
            if not pid:
                continue
            try:
                for page in self.fms.get_paginator('list_compliance_status').paginate(PolicyId=pid):
                    for st in page.get('PolicyComplianceStatusList', []) or []:
                        if any(r.get('ComplianceStatus') == 'NON_COMPLIANT'
                               for r in st.get('EvaluationResults', []) or []):
                            bad.append(f"{p.get('PolicyName', pid)}: {st.get('MemberAccount', '?')}")
            except Exception as e:
                errors.append(f"{p.get('PolicyName', pid)} ({_errCode(e)})")

        if bad:
            more = len(bad) - self.MAX_LISTED
            self.results[rk] = [-1, f'{len(bad)} non-compliant policy/account pair(s): '
                                    + ', '.join(bad[:self.MAX_LISTED]) + (f' and {more} more' if more > 0 else '')]
        elif errors:
            self.results[rk] = [0, 'Unable to evaluate (' + ', '.join(errors) + ')']
        else:
            self.results[rk] = [1, f'All member accounts compliant with {len(policies)} policy(ies) in {self.region}']

    def _regionOutOfAdminScope(self):
        """True only when get_admin_scope positively shows this region is not
        administered by this account; any error/missing data -> False."""
        try:
            scope = (self.fms.get_admin_scope(AdminAccount=self.accountId).get('AdminScope') or {})
        except Exception:
            return False
        rs = scope.get('RegionScope')
        if not isinstance(rs, dict) or rs.get('AllRegionsEnabled', True):
            return False
        regions = rs.get('Regions') or []
        return bool(regions) and self.region not in regions

    def _checkFmsNoNetworkPolicies(self):
        rk = 'fmsNoNetworkPolicies'
        adminAccount, roleStatus, adminErr = None, None, None
        try:
            resp = self._adminAccount()
            adminAccount = resp.get('AdminAccount')
            roleStatus = resp.get('RoleStatus')
        except botocore.exceptions.ClientError as e:
            code = _errCode(e)
            if code == 'ResourceNotFoundException':
                # No Firewall Manager administrator exists for the organization.
                self.addII('fmsAdminAccount', 'none')
                self.results[rk] = [0, 'Not evaluable from member account']
                return
            if code not in NOT_ADMIN_CODES:
                self.results[rk] = [0, f'Unable to evaluate ({code})']
                return
            adminErr = code
        except Exception as e:
            self.results[rk] = [0, f'Unable to evaluate ({_errCode(e)})']
            return

        self.addII('fmsAdminAccount', adminAccount or 'unknown')
        if adminAccount and self.accountId and adminAccount != self.accountId:
            # Another account is the FMS administrator: policies (or their
            # absence) are not visible/meaningful from here.
            self.results[rk] = [0, 'Not evaluable from member account']
            return
        if adminAccount and roleStatus in INACTIVE_ROLE_STATUS:
            self.results[rk] = [0, f'Firewall Manager administrator role is {roleStatus}']
            return

        policies = []
        try:
            policies = self._policies()
        except botocore.exceptions.ClientError as e:
            code = _errCode(e)
            if code in NOT_ADMIN_CODES:
                self.results[rk] = [0, 'Not evaluable from member account']
            else:
                self.results[rk] = [0, f'Unable to evaluate ({code})']
            return
        except Exception as e:
            self.results[rk] = [0, f'Unable to evaluate ({_errCode(e)})']
            return

        self.addII('fmsPolicyCount', len(policies))
        if policies:
            types = sorted({(p.get('SecurityServiceType') or '?') for p in policies})
            self.results[rk] = [
                1, f"{len(policies)} Firewall Manager policy(ies) in {self.region}: {', '.join(types)}"
            ]
            return

        confirmedAdmin = bool(adminAccount) and adminAccount == self.accountId
        if not confirmedAdmin:
            why = adminErr or ('scanned account id unknown' if not self.accountId else 'administrator unknown')
            self.results[rk] = [
                0, f'Unable to evaluate ({why}): cannot confirm this account is the Firewall Manager administrator'
            ]
            return
        if self._regionOutOfAdminScope():
            self.results[rk] = [
                0, f'{self.region} is outside this Firewall Manager administrator\'s region scope (advisory only)'
            ]
            return
        self.results[rk] = [
            -1, f'This account is the Firewall Manager administrator but has no Firewall Manager '
                f'policies in {self.region} - WAF/Shield/security-group/network-firewall baselines '
                'are not centrally enforced across the organization'
        ]
