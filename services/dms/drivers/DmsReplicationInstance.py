import ipaddress

from services.Evaluator import Evaluator


class DmsReplicationInstance(Evaluator):
    """
    Checks for one AWS DMS replication instance (raw describe_replication_instances item).

    securityGroups: {GroupId: describe_security_groups item} for the instance's
    active VPC security groups, or None when they could not be read. Only
    fetched for publicly accessible instances.
    """

    def __init__(self, instance, securityGroups=None):
        super().__init__()
        self.instance = instance
        self.securityGroups = securityGroups
        self._resourceName = instance.get('ReplicationInstanceIdentifier')

        self.addII('replicationInstanceArn', instance.get('ReplicationInstanceArn', 'N/A'))
        self.addII('replicationInstanceClass', instance.get('ReplicationInstanceClass', 'N/A'))
        self.addII('engineVersion', instance.get('EngineVersion', 'N/A'))
        self.addII('publiclyAccessible', instance.get('PubliclyAccessible', 'N/A'))
        self.addII('multiAZ', instance.get('MultiAZ', 'N/A'))

    @staticmethod
    def activeSecurityGroupIds(instance):
        return [sg.get('VpcSecurityGroupId') for sg in instance.get('VpcSecurityGroups', []) or []
                if sg.get('Status') == 'active' and sg.get('VpcSecurityGroupId')]

    @staticmethod
    def _ruleOpenToInternet(perm):
        """True when one ingress rule admits 0.0.0.0/0 or ::/0 (any protocol, any port),
        or its CIDRs of one IP version together cover the whole address space.
        Same test as Prowler check_security_group(rule, '-1', any_address=True, all_ports=True).
        shortcut: managed prefix lists (PrefixListIds) are not expanded; add
        ec2:GetManagedPrefixListEntries if they show up in real findings."""
        for key, cidrKey in (('IpRanges', 'CidrIp'), ('Ipv6Ranges', 'CidrIpv6')):
            nets = []
            for r in perm.get(key, []) or []:
                try:
                    nets.append(ipaddress.ip_network(r.get(cidrKey), strict=False))
                except (TypeError, ValueError):
                    continue
            if any(n.prefixlen == 0 for n in ipaddress.collapse_addresses(nets)):
                return True
        return False

    def _checkDmsReplicationInstancePublic(self):
        key = 'dmsReplicationInstancePublic'
        inst = self.instance
        if 'PubliclyAccessible' not in inst:
            self.results[key] = [0, 'Unable to evaluate (PubliclyAccessible not reported)']
            return
        if not inst.get('PubliclyAccessible'):
            self.results[key] = [1, 'Not publicly accessible']
            return

        ## Prowler exception: a publicly accessible instance is only exposed when an
        ## active security group admits the whole Internet.
        sgIds = self.activeSecurityGroupIds(inst)
        if not sgIds:
            self.results[key] = [1, 'PubliclyAccessible=true but no active security group (not exposed)']
            return
        if self.securityGroups is None:
            self.results[key] = [0, f'PubliclyAccessible=true; unable to read security groups {", ".join(sgIds)}']
            return

        for sgId in sgIds:
            sg = self.securityGroups.get(sgId)
            if not sg:
                continue
            for perm in sg.get('IpPermissions', []) or []:
                if self._ruleOpenToInternet(perm):
                    self.results[key] = [-1, f'PubliclyAccessible=true and security group {sgId} is open to the Internet']
                    return
        self.results[key] = [1, 'PubliclyAccessible=true but security groups do not allow Internet ingress']

    def _checkDmsReplicationInstanceNoMultiAz(self):
        key = 'dmsReplicationInstanceNoMultiAz'
        if 'MultiAZ' not in self.instance:
            self.results[key] = [0, 'Unable to evaluate (MultiAZ not reported)']
        elif self.instance.get('MultiAZ'):
            self.results[key] = [1, 'MultiAZ=true']
        else:
            self.results[key] = [-1, 'MultiAZ=false (single-AZ replication instance)']

    def _checkDmsReplicationInstanceAutoMinorUpgradeDisabled(self):
        key = 'dmsReplicationInstanceAutoMinorUpgradeDisabled'
        if 'AutoMinorVersionUpgrade' not in self.instance:
            self.results[key] = [0, 'Unable to evaluate (AutoMinorVersionUpgrade not reported)']
        elif self.instance.get('AutoMinorVersionUpgrade'):
            self.results[key] = [1, 'AutoMinorVersionUpgrade=true']
        else:
            self.results[key] = [-1, 'AutoMinorVersionUpgrade=false']
