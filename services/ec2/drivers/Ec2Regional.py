import boto3
import botocore

from utils.Config import Config
from services.Evaluator import Evaluator
from services.ec2.drivers.Ec2EbsSnapshot import selfOwnedSnapshots


def compOptEnrollmentStatus(evaluator, compOptClient):
    """compute-optimizer get_enrollment_status, read once per region (shared by
    Ec2Regional and Ec2CompOpt)."""
    return evaluator._sharedMemo(
        ('compute-optimizer', compOptClient.meta.region_name, 'get_enrollment_status'),
        compOptClient.get_enrollment_status)

class Ec2Regional(Evaluator):
    """Regional-level EC2 checks (not resource-specific)"""
    
    def __init__(self, ec2Client, compOptClient=None, rbinClient=None):
        super().__init__()
        self.ec2Client = ec2Client
        self.compOptClient = compOptClient
        self.rbinClient = rbinClient
        
        self._resourceName = f"EC2-Regional-{ec2Client.meta.region_name}"
        
        self.init()

    def _enrollmentStatus(self):
        return compOptEnrollmentStatus(self, self.compOptClient)

    def _ec2InstancePreferences(self):
        return self._memo(('get_recommendation_preferences', 'Ec2Instance'),
                          lambda: self.compOptClient.get_recommendation_preferences(
                              resourceType='Ec2Instance'))
    
    def _checkEBSEncryptionByDefault(self):
        """Check if EBS encryption by default is enabled in this region"""
        try:
            resp = self.ec2Client.get_ebs_encryption_by_default()
            
            encryptionEnabled = resp.get('EbsEncryptionByDefault', False)
            
            if not encryptionEnabled:
                self.results['EBSEncryptionByDefault'] = [-1, 'Disabled']
        
        except Exception as e:
            # If API not available, skip check
            return
    
    def _checkEC2ServiceQuotas(self):
        """Check if EC2 service quotas are approaching limits"""
        try:
            # Get account attributes which include some quotas
            resp = self.ec2Client.describe_account_attributes()
            
            attributes = resp.get('AccountAttributes', [])
            
            # Get current resource counts
            instancesResp = self.ec2Client.describe_instances()
            instanceCount = 0
            for reservation in instancesResp.get('Reservations', []):
                instanceCount += len(reservation.get('Instances', []))
            
            volumesResp = self.ec2Client.describe_volumes()
            volumeCount = len(volumesResp.get('Volumes', []))
            
            snapshotsResp = selfOwnedSnapshots(self, self.ec2Client)
            snapshotCount = len(snapshotsResp.get('Snapshots', []))
            
            # Check against limits
            quotasApproachingLimit = []
            
            for attr in attributes:
                attrName = attr.get('AttributeName')
                attrValues = attr.get('AttributeValues', [])
                
                if not attrValues:
                    continue
                
                limitValue = attrValues[0].get('AttributeValue')
                
                try:
                    limit = int(limitValue)
                except (ValueError, TypeError):
                    continue
                
                # Check specific quotas
                if attrName == 'max-instances':
                    utilization = (instanceCount / limit) * 100 if limit > 0 else 0
                    if utilization > 80:
                        quotasApproachingLimit.append(f"Instances: {instanceCount}/{limit} ({utilization:.0f}%)")
                
                elif attrName == 'max-elastic-ips':
                    eipsResp = self.ec2Client.describe_addresses()
                    eipCount = len(eipsResp.get('Addresses', []))
                    utilization = (eipCount / limit) * 100 if limit > 0 else 0
                    if utilization > 80:
                        quotasApproachingLimit.append(f"Elastic IPs: {eipCount}/{limit} ({utilization:.0f}%)")
            
            # Note: Volume and snapshot limits are typically very high and not returned by describe_account_attributes
            # We'll flag if counts are unusually high (>1000 for volumes, >10000 for snapshots)
            if volumeCount > 1000:
                quotasApproachingLimit.append(f"Volumes: {volumeCount} (consider reviewing)")
            
            if snapshotCount > 10000:
                quotasApproachingLimit.append(f"Snapshots: {snapshotCount} (consider reviewing)")
            
            if quotasApproachingLimit:
                self.results['EC2ServiceQuotas'] = [-1, ', '.join(quotasApproachingLimit)]
        
        except Exception as e:
            # If we can't check quotas, skip
            return

    def _checkComputeOptimizerEnhancedMetrics(self):
        """Check if Compute Optimizer enhanced infrastructure metrics are enabled"""
        if not self.compOptClient:
            return
        try:
            resp = self._enrollmentStatus()
            status = resp.get('status', '')
            if status != 'Active':
                return  # Compute Optimizer not active, skip this check

            # Check recommendation preferences for enhanced metrics
            try:
                prefsResp = self._ec2InstancePreferences()
                preferences = prefsResp.get('recommendationPreferencesDetails', [])

                enhancedMetricsEnabled = False
                for pref in preferences:
                    if pref.get('enhancedInfrastructureMetrics') == 'Active':
                        enhancedMetricsEnabled = True
                        break

                if not enhancedMetricsEnabled:
                    self.results['ComputeOptimizerEnhancedMetrics'] = [-1, 'Not enabled']
            except Exception:
                # If we can't check preferences, flag as not enabled
                self.results['ComputeOptimizerEnhancedMetrics'] = [-1, 'Unable to verify']
        except Exception:
            return

    def _checkComputeOptimizerRightsizingPrefs(self):
        """Check if Compute Optimizer rightsizing preferences are customized"""
        if not self.compOptClient:
            return
        try:
            resp = self._enrollmentStatus()
            status = resp.get('status', '')
            if status != 'Active':
                return  # Compute Optimizer not active, skip

            # Check recommendation preferences
            try:
                prefsResp = self._ec2InstancePreferences()
                preferences = prefsResp.get('recommendationPreferencesDetails', [])

                # Check if any preferences have been customized (lookBackPeriod set)
                hasCustomPrefs = False
                for pref in preferences:
                    if pref.get('lookBackPeriod') and pref.get('lookBackPeriod') != 'DAYS_14':
                        hasCustomPrefs = True
                        break

                if not hasCustomPrefs:
                    self.results['ComputeOptimizerRightsizingPrefs'] = [-1, 'Default preferences']
            except Exception:
                self.results['ComputeOptimizerRightsizingPrefs'] = [-1, 'Unable to verify']
        except Exception:
            return

    def _checkComputeOptimizerExportRecommendations(self):
        """Check if Compute Optimizer recommendation export is configured"""
        if not self.compOptClient:
            return
        try:
            resp = self._enrollmentStatus()
            status = resp.get('status', '')
            if status != 'Active':
                return  # Compute Optimizer not active, skip

            # Check for export jobs
            try:
                exportResp = self.compOptClient.describe_recommendation_export_jobs()
                exportJobs = exportResp.get('recommendationExportJobs', [])

                if not exportJobs:
                    self.results['ComputeOptimizerExportRecommendations'] = [-1, 'No export jobs']
            except Exception:
                self.results['ComputeOptimizerExportRecommendations'] = [-1, 'Unable to verify']
        except Exception:
            return

    # ------------------------------------------------------------------ #
    # WAFS2027 account/region-level preventive controls
    # ------------------------------------------------------------------ #
    @staticmethod
    def _errCode(e):
        if isinstance(e, botocore.exceptions.ClientError):
            return e.response.get('Error', {}).get('Code', 'ClientError')
        return type(e).__name__

    def _checkEc2ImageBlockPublicAccessOff(self):
        """AMI Block Public Access must be 'block-new-sharing' (the only blocking state)."""
        key = 'ec2ImageBlockPublicAccessOff'
        try:
            resp = self.ec2Client.get_image_block_public_access_state()
        except Exception as e:
            self.results[key] = [0, f"Unable to evaluate ({self._errCode(e)})"]
            return

        state = resp.get('ImageBlockPublicAccessState')
        managedBy = resp.get('ManagedBy')
        suffix = f" (managed by {managedBy})" if managedBy else ''
        if state == 'block-new-sharing':
            self.results[key] = [1, f"block-new-sharing{suffix}"]
        elif state == 'unblocked':
            self.results[key] = [-1, f"unblocked{suffix}"]
        else:
            self.results[key] = [0, f"Unable to evaluate (unknown state: {state})"]

    def _checkEc2AllowedAmisNotEnforced(self):
        """Allowed AMIs restricts which AMIs can be discovered and launched. Only
        'enabled' enforces the image criteria; 'audit-mode' only marks AMIs."""
        key = 'ec2AllowedAmisNotEnforced'
        try:
            resp = self.ec2Client.get_allowed_images_settings()
        except Exception as e:
            self.results[key] = [0, f"Unable to evaluate ({self._errCode(e)})"]
            return

        state = resp.get('State')
        managedBy = resp.get('ManagedBy')
        suffix = f" (managed by {managedBy})" if managedBy else ''
        criteria = len(resp.get('ImageCriteria') or [])
        if state == 'enabled':
            self.results[key] = [1, f"enabled with {criteria} image criteria{suffix}"]
        elif state == 'audit-mode':
            self.results[key] = [-1, f"audit-mode: non-allowed AMIs are only identified, not blocked{suffix}"]
        elif state == 'disabled':
            self.results[key] = [-1, f"disabled{suffix}"]
        else:
            self.results[key] = [0, f"Unable to evaluate (unknown state: {state})"]

    def _checkEc2ImdsDefaultNotRequired(self):
        """Account-level IMDS defaults for new launches should require IMDSv2
        (HttpTokens=required) with a hop limit no greater than 2, and IMDSv2
        should be enforced (HttpTokensEnforced=enabled) so a launch that asks
        for IMDSv1 is refused. ManagedBy says whether a declarative policy
        sets these values."""
        key = 'ec2ImdsDefaultNotRequired'
        try:
            resp = self.ec2Client.get_instance_metadata_defaults()
        except Exception as e:
            self.results[key] = [0, f"Unable to evaluate ({self._errCode(e)})"]
            return

        acct = resp.get('AccountLevel') or {}
        tokens = acct.get('HttpTokens')
        endpoint = acct.get('HttpEndpoint')
        hopLimit = acct.get('HttpPutResponseHopLimit')
        enforced = acct.get('HttpTokensEnforced')
        ## botocore and the API reference put ManagedBy inside AccountLevel; the
        ## user guide's example prints it beside AccountLevel, so read both.
        managedBy = acct.get('ManagedBy') or resp.get('ManagedBy')
        suffix = f" (managed by {managedBy})" if managedBy else ''

        if endpoint == 'disabled':
            self.results[key] = [1, f"Instance metadata endpoint disabled by default{suffix}"]
            return

        issues = []
        if tokens != 'required':
            issues.append(f"defaults do not require tokens: HttpTokens={tokens if tokens else 'not set (IMDSv1 allowed unless AMI/launch requires IMDSv2)'}")
        if enforced != 'enabled':
            issues.append(f"tokens not enforced: HttpTokensEnforced={enforced or 'not set'} (a launch can still choose IMDSv1)")
        if isinstance(hopLimit, int) and hopLimit > 2:
            issues.append(f"HttpPutResponseHopLimit={hopLimit} (>2)")

        if issues:
            self.results[key] = [-1, '; '.join(issues) + suffix]
        else:
            hop = f", HttpPutResponseHopLimit={hopLimit}" if hopLimit else ''
            self.results[key] = [1, f"HttpTokens=required, HttpTokensEnforced=enabled{hop}{suffix}"]

    def _checkEc2SnapshotBlockPublicAccessOff(self):
        """EBS snapshot Block Public Access should be 'block-all-sharing'.
        'block-new-sharing' is reported as INFO: existing public snapshots stay
        public (those are reported by EBSSnapshotIsPublic)."""
        key = 'ec2SnapshotBlockPublicAccessOff'
        try:
            resp = self.ec2Client.get_snapshot_block_public_access_state()
        except Exception as e:
            self.results[key] = [0, f"Unable to evaluate ({self._errCode(e)})"]
            return

        state = resp.get('State')
        managedBy = resp.get('ManagedBy')
        suffix = f" (managed by {managedBy})" if managedBy else ''
        if state == 'block-all-sharing':
            self.results[key] = [1, f"block-all-sharing{suffix}"]
        elif state == 'block-new-sharing':
            self.results[key] = [0, f"block-new-sharing{suffix}: new public sharing is blocked but existing public snapshots remain public; consider block-all-sharing"]
        elif state == 'unblocked':
            self.results[key] = [-1, f"unblocked{suffix}"]
        else:
            self.results[key] = [0, f"Unable to evaluate (unknown state: {state})"]

    def _hasSelfOwned(self, kind):
        if kind == 'EBS_SNAPSHOT':
            resp = self.ec2Client.describe_snapshots(OwnerIds=['self'], MaxResults=5)
            return len(resp.get('Snapshots', [])) > 0
        resp = self.ec2Client.describe_images(Owners=['self'], MaxResults=5)
        return len(resp.get('Images', [])) > 0

    def _checkEbsRecycleBinMissing(self):
        """Recycle Bin retention rules protect EBS snapshots / AMIs from
        accidental or malicious deletion. A resource type is required only when
        the region holds self-owned resources of that type.
          FAIL  - no Recycle Bin rule for a required type
          INFO  - rules exist but only tag-level, the region-level rule is not locked
                  (unlocked / pending_unlock), or the locked rule has exclusion tags
          PASS  - a locked region-level rule without exclusions exists for every required type"""
        key = 'ebsRecycleBinMissing'
        if self.rbinClient is None:
            self.results[key] = [0, 'Unable to evaluate (rbin client unavailable)']
            return

        try:
            required = [k for k in ('EBS_SNAPSHOT', 'EC2_IMAGE') if self._hasSelfOwned(k)]
        except Exception as e:
            self.results[key] = [0, f"Unable to evaluate ({self._errCode(e)})"]
            return

        if not required:
            self.results[key] = [1, 'No self-owned EBS snapshots or AMIs in this region']
            return

        missing, warns, ok = [], [], []
        try:
            for rtype in required:
                rules = []
                paginator = self.rbinClient.get_paginator('list_rules')
                for page in paginator.paginate(ResourceType=rtype):
                    rules.extend(page.get('Rules', []))

                if not rules:
                    missing.append(rtype)
                    continue

                regionLocked = regionLockedExcl = regionUnlocked = tagLevel = 0
                for summary in rules:
                    detail = self.rbinClient.get_rule(Identifier=summary['Identifier'])
                    lockState = detail.get('LockState') or summary.get('LockState')
                    if detail.get('ResourceTags'):
                        tagLevel += 1
                    elif lockState == 'locked':
                        # a region-level rule with exclusion tags leaves the excluded
                        # resources unprotected
                        if detail.get('ExcludeResourceTags'):
                            regionLockedExcl += 1
                        else:
                            regionLocked += 1
                    else:
                        # 'unlocked' or 'pending_unlock' - the rule can be deleted
                        regionUnlocked += 1

                if regionLocked:
                    ok.append(rtype)
                elif regionLockedExcl:
                    warns.append(f"{rtype}: locked region-level rule excludes resources by tag; excluded resources are not protected")
                elif regionUnlocked:
                    warns.append(f"{rtype}: region-level rule not locked")
                else:
                    warns.append(f"{rtype}: only tag-level rule(s) ({tagLevel}); untagged resources are not protected")
        except Exception as e:
            self.results[key] = [0, f"Unable to evaluate ({self._errCode(e)})"]
            return

        if missing:
            msg = 'No Recycle Bin rule for: ' + ', '.join(missing)
            if warns:
                msg += '; ' + '; '.join(warns)
            self.results[key] = [-1, msg]
        elif warns:
            self.results[key] = [0, '; '.join(warns)]
        else:
            self.results[key] = [1, 'Locked region-level Recycle Bin rule for: ' + ', '.join(ok)]

    @staticmethod
    def _listIds(items):
        return ', '.join(items[:5]) + (f" (+{len(items) - 5} more)" if len(items) > 5 else '')

    def _checkTgwAutoAcceptSharedAttachments(self):
        """Prowler ec2_transitgateway_auto_accept_vpc_attachments (FSBP EC2.23):
        a transit gateway owned by this account should not auto-accept attachment
        requests from accounts it is shared with. Transit gateways shared into this
        account are skipped (only the owner can change the option)."""
        key = 'tgwAutoAcceptSharedAttachments'
        selfAccount = (Config.get('stsInfo', {}) or {}).get('Account')
        try:
            tgws = []
            for page in self.ec2Client.get_paginator('describe_transit_gateways').paginate():
                tgws.extend(page.get('TransitGateways', []))
        except Exception as e:
            self.results[key] = [0, f"Unable to evaluate ({self._errCode(e)})"]
            return
        owned = [t for t in tgws if t.get('State') not in ('deleting', 'deleted')
                 and (not selfAccount or not t.get('OwnerId') or t.get('OwnerId') == selfAccount)]
        if not owned:
            return
        bad = [t['TransitGatewayId'] for t in owned
               if (t.get('Options') or {}).get('AutoAcceptSharedAttachments') == 'enable']
        if bad:
            self.results[key] = [-1, f"Auto-accept shared attachments enabled: {self._listIds(bad)}"]
        else:
            self.results[key] = [1, f"{len(owned)} transit gateway(s) do not auto-accept shared attachments"]

    def _checkClientVpnConnectionLoggingDisabled(self):
        """Prowler ec2_client_vpn_endpoint_connection_logging_enabled (FSBP EC2.51):
        Client VPN endpoints should log client connections to CloudWatch Logs."""
        key = 'clientVpnConnectionLoggingDisabled'
        try:
            endpoints = []
            for page in self.ec2Client.get_paginator('describe_client_vpn_endpoints').paginate():
                endpoints.extend(page.get('ClientVpnEndpoints', []))
        except Exception as e:
            self.results[key] = [0, f"Unable to evaluate ({self._errCode(e)})"]
            return
        live = [ep for ep in endpoints if (ep.get('Status') or {}).get('Code') not in ('deleting', 'deleted')]
        if not live:
            return
        bad = [ep['ClientVpnEndpointId'] for ep in live
               if not (ep.get('ConnectionLogOptions') or {}).get('Enabled')]
        if bad:
            self.results[key] = [-1, f"Client connection logging disabled: {self._listIds(bad)}"]
        else:
            self.results[key] = [1, f"{len(live)} Client VPN endpoint(s) log client connections"]

    def _checkVpcEndpointServiceOpenPrincipal(self):
        """Prowler vpc_endpoint_services_allowed_principals_trust_boundaries: an
        endpoint service (PrivateLink) of this account that allows principal '*'
        lets any AWS account request a connection. Prowler also fails any account
        outside its trusted_account_ids setting; SSv2 has no such setting, so other
        accounts are reported as INFO for review."""
        key = 'vpcEndpointServiceOpenPrincipal'
        selfAccount = (Config.get('stsInfo', {}) or {}).get('Account')
        try:
            services = []
            for page in self.ec2Client.get_paginator('describe_vpc_endpoint_service_configurations').paginate():
                services.extend(page.get('ServiceConfigurations', []))
        except Exception as e:
            self.results[key] = [0, f"Unable to evaluate ({self._errCode(e)})"]
            return
        services = [s for s in services if s.get('ServiceState') not in ('Deleting', 'Deleted', 'Failed')]
        if not services:
            return
        wildcard, external, errors = [], [], []
        for svc in services:
            sid = svc.get('ServiceId')
            try:
                principals = []
                for page in self.ec2Client.get_paginator('describe_vpc_endpoint_service_permissions').paginate(ServiceId=sid):
                    principals.extend(p.get('Principal') for p in page.get('AllowedPrincipals', []))
            except Exception as e:
                errors.append(f"{sid} ({self._errCode(e)})")
                continue
            for principal in principals:
                if principal == '*':
                    wildcard.append(sid)
                    break
            else:
                accounts = set()
                for principal in principals:
                    parts = str(principal).split(':')
                    acct = parts[4] if len(parts) > 4 else str(principal)
                    if acct.isdigit() and acct != selfAccount:
                        accounts.add(acct)
                if accounts:
                    external.append(f"{sid} -> {', '.join(sorted(accounts))}")
        errNote = f"; unable to read permissions of {self._listIds(errors)}" if errors else ''
        if wildcard:
            self.results[key] = [-1, f"Any AWS account (principal '*') allowed on: {self._listIds(wildcard)}{errNote}"]
        elif errors:
            self.results[key] = [0, f"Unable to evaluate{errNote}"]
        elif external:
            self.results[key] = [0, f"Other accounts allowed (review they are trusted): {'; '.join(external[:5])}"]
        else:
            self.results[key] = [1, f"{len(services)} endpoint service(s) allow no external principals"]
