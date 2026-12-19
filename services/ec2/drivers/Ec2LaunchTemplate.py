import ipaddress

import botocore

from services.Evaluator import Evaluator
from services.ec2.drivers.Ec2UserDataScan import decodeUserData, findSecrets


class Ec2LaunchTemplate(Evaluator):
    """Launch template checks. Every version is scanned: old versions stay readable
    (ec2:DescribeLaunchTemplateVersions) and launchable until they are deleted."""

    def __init__(self, template, ec2Client):
        super().__init__()
        self.template = template
        self.ec2Client = ec2Client

        self._resourceName = template['LaunchTemplateId']

        self.init()

    def _getVersions(self):
        """All versions of the template, read once for all checks (a failed call is
        cached and re-raised to each check)."""
        def fetch():
            versions = []
            paginator = self.ec2Client.get_paginator('describe_launch_template_versions')
            for page in paginator.paginate(LaunchTemplateId=self.template['LaunchTemplateId']):
                versions.extend(page.get('LaunchTemplateVersions', []))
            return sorted(versions, key=lambda x: x.get('VersionNumber', 0))
        return self._memo(('describe_launch_template_versions', self.template['LaunchTemplateId']), fetch)

    def _checkEc2UserDataSecrets(self):
        key = 'ec2UserDataSecrets'
        try:
            versions = self._getVersions()
        except botocore.exceptions.ClientError as e:
            self.results[key] = [0, f"Unable to evaluate ({e.response.get('Error', {}).get('Code', 'ClientError')})"]
            return

        flagged = []
        withUserData = 0
        for v in versions:
            userData = (v.get('LaunchTemplateData') or {}).get('UserData')
            if not userData:
                continue
            withUserData += 1
            found = findSecrets(decodeUserData(userData))
            if found:
                default = ' default' if v.get('DefaultVersion') else ''
                flagged.append(f"v{v.get('VersionNumber')}{default}: {', '.join(found)}")

        if flagged:
            self.results[key] = [-1, 'User data contains credentials (values masked) - ' + '; '.join(flagged)]
        elif withUserData:
            self.results[key] = [1, f"No credential patterns in {withUserData} version(s) with user data"]
        else:
            self.results[key] = [1, 'No user data']

    @staticmethod
    def _eniPublicIps(eni):
        """Globally routable addresses of an existing ENI (Prowler: association
        public IP, a global private IP, or a global IPv6 address)."""
        ips = []
        for p in eni.get('PrivateIpAddresses', []) or []:
            for ip in ((p.get('Association') or {}).get('PublicIp'), p.get('PrivateIpAddress')):
                try:
                    if ip and ipaddress.ip_address(ip).is_global:
                        ips.append(ip)
                except ValueError:
                    pass
        for p in eni.get('Ipv6Addresses', []) or []:
            ip = p.get('Ipv6Address')
            try:
                if ip and ipaddress.ip_address(ip).is_global:
                    ips.append(ip)
            except ValueError:
                pass
        return ips

    def _describeEni(self, eniId):
        """describe_network_interfaces for one ENI, shared across versions and
        templates. A deleted ENI is [] (Prowler skips ENIs it cannot see)."""
        def fetch():
            try:
                return self.ec2Client.describe_network_interfaces(NetworkInterfaceIds=[eniId]).get('NetworkInterfaces', [])
            except botocore.exceptions.ClientError as e:
                if e.response.get('Error', {}).get('Code') == 'InvalidNetworkInterfaceID.NotFound':
                    return []
                raise
        return self._sharedMemo(('ec2', self.ec2Client.meta.region_name, 'describe_network_interfaces', eniId), fetch)

    def _checkEc2LaunchTemplatePublicIp(self):
        """Prowler ec2_launch_template_no_public_ip (Security Hub EC2.25): a template
        version that sets AssociatePublicIpAddress on a network interface, or attaches
        an existing ENI (NetworkInterfaceId) that holds a public address. Only that
        rare second case calls ec2:DescribeNetworkInterfaces."""
        key = 'ec2LaunchTemplatePublicIp'
        try:
            versions = self._getVersions()
        except botocore.exceptions.ClientError as e:
            self.results[key] = [0, f"Unable to evaluate ({e.response.get('Error', {}).get('Code', 'ClientError')})"]
            return

        autoAssign, eniPublic, unreadable = [], [], []
        for v in versions:
            label = f"v{v.get('VersionNumber')}"
            enis = (v.get('LaunchTemplateData') or {}).get('NetworkInterfaces', []) or []
            if any(e.get('AssociatePublicIpAddress') for e in enis):
                autoAssign.append(label)
            eniIds = [e['NetworkInterfaceId'] for e in enis if e.get('NetworkInterfaceId')]
            if not eniIds:
                continue
            try:
                if any(self._eniPublicIps(eni) for eid in eniIds for eni in self._describeEni(eid)):
                    eniPublic.append(label)
            except botocore.exceptions.ClientError as e:
                unreadable.append(f"{label} ({e.response.get('Error', {}).get('Code', 'ClientError')})")

        if autoAssign or eniPublic:
            parts = []
            if autoAssign:
                parts.append(f"AssociatePublicIpAddress in {', '.join(autoAssign)}")
            if eniPublic:
                parts.append(f"ENI with public IP in {', '.join(eniPublic)}")
            self.results[key] = [-1, '; '.join(parts)]
        elif unreadable:
            self.results[key] = [0, f"Unable to evaluate attached ENI(s): {', '.join(unreadable)}"]
        else:
            self.results[key] = [1, f"No public IP in {len(versions)} version(s)"]
