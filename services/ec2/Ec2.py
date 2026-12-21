# https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/ec2/client/describe_instances.html

import boto3
import botocore
import requests
from datetime import date, datetime, timedelta

import re
import json
import time

from utils.Tools import _pi
from utils.Tools import _warn

from utils.Config import Config
from utils import CostExplorer
from services.Evaluator import _isTransient
from services.ec2.acctCache import acctKey
from services.Service import Service
from services.ec2.drivers.Ec2Instance import Ec2Instance
from services.ec2.drivers.Ec2CompOpt import Ec2CompOpt
from services.ec2.drivers.Ec2EbsVolume import Ec2EbsVolume
from services.ec2.drivers.Ec2SecGroup import Ec2SecGroup
from services.ec2.drivers.Ec2CostExplorerRecs import Ec2CostExplorerRecs
from services.ec2.drivers.Ec2EIP import Ec2EIP
from services.ec2.drivers.Ec2ElbCommon import Ec2ElbCommon
from services.ec2.drivers.Ec2ElbClassic import Ec2ElbClassic
from services.ec2.drivers.Ec2AutoScaling import Ec2AutoScaling
from services.ec2.drivers.Ec2EbsSnapshot import Ec2EbsSnapshot
from services.ec2.drivers.Ec2Vpc import Ec2Vpc, getPeerRouteContext
from services.ec2.drivers.Ec2NACL import Ec2NACL
from services.ec2.drivers.Ec2Regional import Ec2Regional
from services.ec2.drivers.Ec2KeyPair import Ec2KeyPair
from services.ec2.drivers.Ec2SSM import Ec2SSM
from services.ec2.drivers.Ec2Ami import Ec2Ami
from services.ec2.drivers.Ec2EbsSnapshotSharing import Ec2EbsSnapshotSharing
from services.ec2.drivers.Ec2LaunchTemplate import Ec2LaunchTemplate
from services.ec2.drivers.Ec2VpcEndpoint import Ec2VpcEndpoint
from services.ec2.drivers.Ec2VpnConnection import Ec2VpnConnection
from services.ec2.drivers.Ec2DataTierSecGroup import Ec2DataTierSecGroup, classifyDataTierEni
from services.ec2.drivers.Ec2ImageBuilder import Ec2ImageBuilder
from services.ec2.drivers.Ec2NetworkInterface import Ec2NetworkInterface, classifyEni, getSubnetRouting

import concurrent.futures as cf

# SQL Server end of extended support (PT dates), from Microsoft Lifecycle:
# https://learn.microsoft.com/en-us/lifecycle/products/?terms=sql%20server
# e.g. https://learn.microsoft.com/en-us/lifecycle/products/sql-server-2016
# Used only when endoflife.date cannot be read. Checked 2026-12-17.
SQL_SERVER_EOL = {
    2012: date(2022, 7, 12),
    2014: date(2024, 7, 9),
    2016: date(2026, 7, 14),
    2017: date(2027, 10, 12),
    2019: date(2030, 1, 8),
    2022: date(2033, 1, 11),
    2025: date(2036, 1, 6),
}

# Windows Server LTSC end of extended support (PT dates), from Microsoft
# Lifecycle, e.g. https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2022
# Used only when endoflife.date cannot be read. Checked 2026-12-17.
WINDOWS_SERVER_EOL = {
    '2008': date(2020, 1, 14),
    '2012': date(2023, 10, 10),
    '2016': date(2027, 1, 12),
    '2019': date(2029, 1, 9),
    '2022': date(2031, 10, 14),
    '2025': date(2034, 11, 14),
}


def sqlEolYear(releases, today):
    """Newest SQL Server year (int) whose every release is past EOL.

    releases is the endoflife.date mssqlserver payload: 'cycle' there is the
    engine version ('13.0-sp3'), so the year is read from 'releaseLabel'.
    A year counts as EOL only when all its service packs are. Falls back to
    SQL_SERVER_EOL when the payload is missing or not in that shape.
    """
    lastEol = {}
    try:
        for prod in releases:
            m = re.match(r'\s*(\d{4})\b', str(prod.get('releaseLabel') or ''))
            if not m:
                continue
            eol = datetime.strptime(prod['eol'], '%Y-%m-%d').date()
            year = int(m.group(1))
            lastEol[year] = max(eol, lastEol.get(year, eol))
    except (TypeError, ValueError, KeyError, AttributeError):
        lastEol = {}
    if not lastEol:
        lastEol = SQL_SERVER_EOL
    past = [y for y, eol in lastEol.items() if today > eol]
    return max(past) if past else None


class Ec2(Service):
    CHARTSTYPE = {
        'EC2 Instance Family Pricing': 'bar',
        'EC2 Instance Utilization': 'bar'
    }

    def __init__(self, region):
        super().__init__(region)
        ssBoto = self.ssBoto
        
        self.ec2Client = ssBoto.client('ec2', config=self.bConfig)
        self.ssmClient = ssBoto.client('ssm', config=self.bConfig)
        self.compOptClient = ssBoto.client('compute-optimizer', config=self.bConfig)
        self.ceClient = ssBoto.client('ce', config=self.bConfig)
        self.elbClient = ssBoto.client('elbv2', config=self.bConfig)
        self.elbClassicClient = ssBoto.client('elb', config=self.bConfig)
        self.asgClient = ssBoto.client('autoscaling', config=self.bConfig)
        self.wafv2Client = ssBoto.client('wafv2', config=self.bConfig)
        self.cwClient = ssBoto.client('cloudwatch', config=self.bConfig)
        self.rbinClient = ssBoto.client('rbin', config=self.bConfig)
        self.orgClient = ssBoto.client('organizations', config=self.bConfig)
        self.ibClient = ssBoto.client('imagebuilder', config=self.bConfig)
        
        self.getOutdateSQLVersion()
        self.getWindowsVersion()

        self.setChartsType(self.CHARTSTYPE)
        self.setChartData({
            "EC2 Instance Utilization": {
                'Under Provisioned': 0,
                'Over Provisioned': 0,
                'Spiky': 0,
                'Right Sized': 0
            }
        })

        self.chartGen = None
    
    def getOutdateSQLVersion(self):
        outdateVersion = Config.get('SQLEolVersion', None)
        if outdateVersion != None:
            return outdateVersion
        
        releases = None
        try:
            resp = requests.get("https://endoflife.date/api/mssqlserver.json", timeout=10)
            releases = resp.json()
        except (requests.exceptions.RequestException, ValueError):
            print("Unable to retrieve endoflife mssqlserver information, using built-in EOL dates")

        outdateVersion = sqlEolYear(releases, date.today())
        Config.set('SQLEolVersion', outdateVersion)
        return outdateVersion
        
    
    def getWindowsVersion(self):
        outdateWindowsVersion = Config.get('WindowsEolVersion', None)
        if outdateWindowsVersion != None:
            return outdateWindowsVersion
            
        mEOL = None
        mCycle = None
        today = date.today()
        newest = max(WINDOWS_SERVER_EOL, key=WINDOWS_SERVER_EOL.get)
        arr = {cyc: {'isOutdate': today > eol, 'isLatest': cyc == newest}
               for cyc, eol in WINDOWS_SERVER_EOL.items()}
        
        try:
            resp = requests.get("https://endoflife.date/api/windows-server.json",  timeout=10)
            parsed = {}
            for prod in resp.json():
                # endoflife.date sends lts as a JSON bool, not the text 'false'
                if prod.get('lts') is not True:
                    continue
                eolDate = datetime.strptime(prod['eol'], '%Y-%m-%d').date()
                isOutdate = True if date.today() > eolDate else False
                parsed[str(prod['cycle'])] = {'isOutdate': isOutdate, 'isLatest': False}
                
                if mEOL == None or eolDate > mEOL:
                    mCycle = str(prod['cycle'])
                    mEOL = eolDate
                    
            if mCycle is not None:
                arr = parsed
                arr[mCycle]['isLatest'] = True
            
        except (requests.exceptions.RequestException, ValueError, KeyError, TypeError, AttributeError):
            print("Unable to retrieve endoflife Windows Server information, using built-in EOL dates")
        
        Config.set('WindowsEolVersion', arr)
        
    
    # get EC2 Instance resources
    def getResources(self):
        filters = []
        if self.tags:
            filters = self.tags
                
        results = self.ec2Client.describe_instances(
            Filters = filters
        )
        
        arrs = results.get('Reservations')
        while results.get('NextToken') is not None:
            results = self.ec2Client.describe_instances(
                Filters = filters,
                NextToken = results.get('NextToken')
            )    
            arrs = arrs + results.get('Reservations')
        
        resources = []
        for arr in arrs:
            for instance in arr['Instances']:
                if instance['State']['Name'] != 'terminated':
                    resources.append(arr)
                    break
        
        return resources
    
    def _getAllSecurityGroupsCached(self):
        """One full-region describe_security_groups(), memoized per region and
        reused by getEC2SecurityGroups/getELBSecurityGroup/getDefaultSG instead
        of each doing its own describe_security_groups(GroupIds=...) call.
        Real fleets share a small number of SGs across many instances/ELBs -
        this call should scale with unique-SG count, not instance/ELB count."""
        cacheKey = acctKey('ec2::allsgs::' + self.region)
        cached = Config.get(cacheKey, None)
        if cached is not None:
            return cached

        byId = {}
        result = self.ec2Client.describe_security_groups()
        for group in result.get('SecurityGroups'):
            byId[group['GroupId']] = group

        while result.get('NextToken') is not None:
            result = self.ec2Client.describe_security_groups(
                NextToken = result.get('NextToken')
            )
            for group in result.get('SecurityGroups'):
                byId[group['GroupId']] = group

        Config.set(cacheKey, byId)
        return byId

    def getEC2SecurityGroups(self,instance):
        if 'SecurityGroups' not in instance:
            print(f"Security Group not found in {instance['InstanceId']}")
            return {}

        allSGs = self._getAllSecurityGroupsCached()
        arr = [allSGs[group['GroupId']] for group in instance['SecurityGroups'] if group['GroupId'] in allSGs]

        if not self.tags:
            return arr

        finalArr = []
        for i, detail in enumerate(arr):
            if 'Tags' in detail and self.resourceHasTags(detail['Tags']):
                finalArr.append(arr[i])

        return finalArr

    def getEBSResources(self):
        filters = []
        
        if self.tags:
            filters = self.tags
        
        results = self.ec2Client.describe_volumes(
            Filters = filters
        )
        
        arr = results.get('Volumes')
        while results.get('NextToken') is not None:
            results = self.ec2Client.describe_volumes(
                Filters = filters,
                NextToken = results.get('NextToken')
            )    
            arr = arr + results.get('Volumes')

        return arr
        
    def getELB(self):
        results = self.elbClient.describe_load_balancers()
        
        arr = results.get('LoadBalancers')
        while results.get('NextMarker') is not None:
            results = self.elbClient.describe_load_balancers(
                Marker = results.get('NextMarker')
            )
            arr = arr + results.get('LoadBalancers')
            
        ## TO DO: support tagging later
        
        if not self.tags:
            return arr

        # describe_tags accepts up to 20 ResourceArns per call - batch instead
        # of one call per load balancer.
        lbByArn = {lb['LoadBalancerArn']: lb for lb in arr}
        allArns = list(lbByArn.keys())

        filteredResults = []
        for i in range(0, len(allArns), 20):
            chunk = allArns[i:i+20]
            tagResults = self.elbClient.describe_tags(ResourceArns = chunk)
            for desc in tagResults.get('TagDescriptions', []):
                if self.resourceHasTags(desc['Tags']):
                    filteredResults.append(lbByArn[desc['ResourceArn']])

        return filteredResults
        
    def getELBClassic(self):
        results = self.elbClassicClient.describe_load_balancers()
        
        arr = results.get('LoadBalancerDescriptions')
        while results.get('NextMarker') is not None:
            # Classic LB pagination must use the classic (elb) client
            results = self.elbClassicClient.describe_load_balancers(
                Marker = results.get('NextMarker')
            )

            arr = arr + results.get('LoadBalancerDescriptions')
            
        return arr
        
    def getELBSecurityGroup(self, elb):
        if 'SecurityGroups' not in elb:
            return []

        groupIds = list(elb['SecurityGroups'])
        if len(groupIds) == 0:
            return []

        allSGs = self._getAllSecurityGroupsCached()
        arr = [allSGs[gid] for gid in groupIds if gid in allSGs]

        if not self.tags:
            return arr

        finalArr = []
        for i, detail in enumerate(arr):
            if self.resourceHasTags(detail['Tags']):
                finalArr.append(arr[i])

        return finalArr

    def getASGResources(self):
        filters = []
        if self.tags:
            filters = self.tags
        
        results = self.asgClient.describe_auto_scaling_groups(
            Filters = filters
        )
        arr = results.get('AutoScalingGroups')
        while results.get('NextToken') is not None:
            results = self.asgClient.describe_auto_scaling_groups(
                Filters = filters,
                NextToken = results.get('NextToken')
            )
            
            arr = arr + results.get('AutoScalingGroups')
        
        return arr
        
    def getEIPResources(self):
        filters = []
        if self.tags:
            filters = self.tags
            
        result = self.ec2Client.describe_addresses(
            Filters = filters    
        )
        arr = result.get('Addresses')
        
        if not self.tags:
            return arr
        
        finalArr = []
        for i, detail in enumerate(arr):
            if 'Tags' in detail and self.resourceHasTags(detail['Tags']):
                finalArr.append(arr[i])
        
        return finalArr    
        
    def getDefaultSG(self):
        allSGs = self._getAllSecurityGroupsCached()
        defaultSGs = {gid: group for gid, group in allSGs.items() if group.get('GroupName') == 'default'}

        if not self.tags:
            return defaultSGs
        
        finalArr = []
        
        for i, detail in defaultSGs.items():
            if 'Tags' in detail and self.resourceHasTags(detail['Tags']):
                finalArr.append(defaultSGs[i])
        
        return finalArr
        
    def getVpcs(self):
        filters = []
        if self.tags is not None:
            filters = self.tags
            
        result = self.ec2Client.describe_vpcs(
            Filters = filters
        )
        
        vpcList = result.get('Vpcs')
        while result.get('NextToken') is not None:
            result = self.ec2Client.describe_vpcs(
                Filters = filters,
                NextToken = result.get('NextToken')
            )
            vpcList = vpcList + result.get('Vpcs')
        
        return vpcList
        
    def getFlowLogs(self):
        ## No filter check in flow logs because the filter should be applied on VPC level
        result = self.ec2Client.describe_flow_logs()
        
        flowLogList = result.get('FlowLogs')
        while result.get('NextToken') is not None:
            result = self.ec2Client.describe_flow_logs(
                NextToken = result.get('NextToken')
            )
            flowLogList = flowLogList + result.get('FlowLogs')
        
        return flowLogList
        
    def getNetworkACLs(self):
        networkACLs = []
        paginator = self.ec2Client.get_paginator('describe_network_acls')
        for page in paginator.paginate():
            networkACLs.extend(page.get('NetworkAcls', []))
        return networkACLs

    def getInstanceAllSecurityGroups(self, instance):
        """Every security group on the instance's network interfaces (no tag filter:
        the groups decide what the instance accepts). Returns (groups, errorCode):
        (None, '<code>') when unreadable, (groups, None) otherwise - the error is
        returned with the result, not stored on self, so it cannot leak across
        instances."""
        ids = {g.get('GroupId') for g in instance.get('SecurityGroups', []) or []}
        for eni in instance.get('NetworkInterfaces', []) or []:
            ids.update(g.get('GroupId') for g in eni.get('Groups', []) or [])
        try:
            allSGs = self._getAllSecurityGroupsCached()
        except botocore.exceptions.ClientError as e:
            return None, e.response.get('Error', {}).get('Code', 'ClientError')
        return [allSGs[i] for i in sorted(i for i in ids if i) if i in allSGs], None

    def getDataTierSecurityGroups(self, enis):
        """{groupId: (group, {kind: [eniId, ...]})} for security groups attached to
        managed data-store network interfaces (tag filter applied to the groups)."""
        usage = {}
        for eni in enis:
            kind = classifyDataTierEni(eni)
            if kind is None:
                continue
            for g in eni.get('Groups', []) or []:
                usage.setdefault(g.get('GroupId'), {}).setdefault(kind, []).append(eni.get('NetworkInterfaceId'))
        if not usage:
            return {}
        allSGs = self._getAllSecurityGroupsCached()
        out = {}
        for gid, kinds in usage.items():
            group = allSGs.get(gid)
            if group is None:
                continue
            if self.tags and not ('Tags' in group and self.resourceHasTags(group['Tags'])):
                continue
            out[gid] = (group, kinds)
        return out

    def getKeyPairs(self):
        filters = []
        if self.tags:
            filters = self.tags

        result = self.ec2Client.describe_key_pairs(
            Filters=filters
        )
        return result.get('KeyPairs', [])

    def getInstanceKeyNames(self, instances):
        """Collect all key names actively used by running/stopped instances"""
        keyNames = set()
        for instanceArr in instances:
            for instanceData in instanceArr['Instances']:
                keyName = instanceData.get('KeyName')
                if keyName:
                    keyNames.add(keyName)
        return keyNames

    def getSSMManagedInstances(self):
        """Get set of instance IDs managed by SSM.

        Returns a set of managed instance IDs on success, or None if the
        SSM API call fails (e.g. missing ssm:DescribeInstanceInformation
        permission, or SSM unavailable in the region). Returning None lets
        the caller skip the SSM check entirely instead of flagging every
        instance as unmanaged (false positives).
        """
        managedSet = set()
        pingStatus = {}
        platform = {}
        self.ssmError = None
        self.ssmPingStatus = pingStatus
        self.ssmPlatform = platform
        try:
            # MaxResults=50 is the API maximum — request full pages to
            # minimize round-trips for large fleets.
            results = self.ssmClient.describe_instance_information(MaxResults=50)
            for info in results.get('InstanceInformationList', []):
                managedSet.add(info['InstanceId'])
                pingStatus[info['InstanceId']] = info.get('PingStatus')
                platform[info['InstanceId']] = info.get('PlatformType')
            
            while results.get('NextToken'):
                results = self.ssmClient.describe_instance_information(
                    MaxResults=50,
                    NextToken=results['NextToken']
                )
                for info in results.get('InstanceInformationList', []):
                    managedSet.add(info['InstanceId'])
                    pingStatus[info['InstanceId']] = info.get('PingStatus')
                    platform[info['InstanceId']] = info.get('PlatformType')
        except botocore.exceptions.ClientError as e:
            self.ssmError = e.response['Error']['Code']
            _warn("Unable to retrieve SSM managed instances ({}); skipping SSM check to avoid false positives.".format(e.response['Error']['Code']))
            return None
        except Exception as e:
            self.ssmError = type(e).__name__
            _warn("Unable to retrieve SSM managed instances ({}); skipping SSM check to avoid false positives.".format(e))
            return None
        return managedSet

    def _ruleSelected(self, ruleName):
        """True when no --rules filter is set or ruleName is in it. Used to skip
        expensive pre-fetches whose only consumer is a single check."""
        rules = Config.get(self.RULESPREFIX, []) or []
        return not rules or ruleName.lower() in rules

    def getSelfImages(self):
        """AMIs owned by this account (paginated; tag filters applied)."""
        kwargs = {'Owners': ['self']}
        if self.tags:
            kwargs['Filters'] = self.tags
        images = []
        paginator = self.ec2Client.get_paginator('describe_images')
        for page in paginator.paginate(**kwargs):
            images.extend(page.get('Images', []))
        return images

    def getOrgContext(self):
        """Organization membership for outside-org sharing checks, cached per scan.
        inOrg: True / False / None (unknown). accounts: set of member account IDs, or
        None when not listable (only the management or a delegated admin account can
        call organizations:ListAccounts)."""
        cacheKey = acctKey('ec2::orgContext')
        cached = Config.get(cacheKey, None)
        if cached is not None:
            return cached

        ctx = {'inOrg': None, 'accounts': None, 'error': None, 'orgId': None}
        transient = False
        try:
            org = self.orgClient.describe_organization()
            ctx['inOrg'] = True
            ctx['orgId'] = (org.get('Organization') or {}).get('Id')
        except botocore.exceptions.ClientError as e:
            code = e.response['Error']['Code']
            if code == 'AWSOrganizationsNotInUseException':
                ctx['inOrg'] = False
            else:
                ctx['error'] = code
                transient = _isTransient(e)
        except Exception as e:
            ctx['error'] = type(e).__name__
            transient = _isTransient(e)

        if ctx['inOrg'] is True:
            try:
                accounts = set()
                paginator = self.orgClient.get_paginator('list_accounts')
                for page in paginator.paginate():
                    for acct in page.get('Accounts', []):
                        accounts.add(acct['Id'])
                ctx['accounts'] = accounts
            except botocore.exceptions.ClientError as e:
                ctx['accountsError'] = e.response['Error']['Code']
                transient = _isTransient(e)
            except Exception as e:
                ctx['accountsError'] = type(e).__name__
                transient = _isTransient(e)

        if not transient:   # throttling / 5xx: not cached, the next caller retries
            Config.set(cacheKey, ctx)
        return ctx

    def getSelfSnapshots(self):
        """Self-owned EBS snapshots (paginated; tag filters applied)."""
        kwargs = {'OwnerIds': ['self']}
        if self.tags:
            kwargs['Filters'] = self.tags
        snapshots = []
        paginator = self.ec2Client.get_paginator('describe_snapshots')
        for page in paginator.paginate(**kwargs):
            snapshots.extend(page.get('Snapshots', []))
        return snapshots

    def getSnapshotSharing(self, snapshots=None):
        """[(snapshot, {'perms': [...]} | {'error': code})] for every self-owned
        snapshot. describe_snapshot_attribute is one call per snapshot, so the
        calls are made concurrently (botocore clients are thread-safe)."""
        if snapshots is None:
            snapshots = Ec2.getSelfSnapshots(self)

        def fetch(snap):
            try:
                resp = self.ec2Client.describe_snapshot_attribute(
                    SnapshotId = snap['SnapshotId'],
                    Attribute = 'createVolumePermission'
                )
                return {'perms': resp.get('CreateVolumePermissions', [])}
            except botocore.exceptions.ClientError as e:
                return {'error': e.response['Error']['Code']}
            except Exception as e:
                return {'error': type(e).__name__}

        if not snapshots:
            return []
        with cf.ThreadPoolExecutor(max_workers=8) as executor:
            perms = list(executor.map(fetch, snapshots))
        return list(zip(snapshots, perms))

    def getImageLaunchPermissions(self, images):
        """{imageId: {'perms': [...]} | {'error': code}} - describe_image_attribute
        (launchPermission) is one call per AMI, so calls are made concurrently."""
        def fetch(image):
            try:
                resp = self.ec2Client.describe_image_attribute(
                    ImageId = image['ImageId'],
                    Attribute = 'launchPermission'
                )
                return {'perms': resp.get('LaunchPermissions', [])}
            except botocore.exceptions.ClientError as e:
                return {'error': e.response['Error']['Code']}
            except Exception as e:
                return {'error': type(e).__name__}

        if not images:
            return {}
        with cf.ThreadPoolExecutor(max_workers=8) as executor:
            perms = list(executor.map(fetch, images))
        return {img['ImageId']: p for img, p in zip(images, perms)}

    def getLaunchTemplates(self):
        kwargs = {}
        if self.tags:
            kwargs['Filters'] = self.tags
        templates = []
        paginator = self.ec2Client.get_paginator('describe_launch_templates')
        for page in paginator.paginate(**kwargs):
            templates.extend(page.get('LaunchTemplates', []))
        return templates

    def getVpcEndpoints(self):
        kwargs = {}
        if self.tags:
            kwargs['Filters'] = self.tags
        endpoints = []
        paginator = self.ec2Client.get_paginator('describe_vpc_endpoints')
        for page in paginator.paginate(**kwargs):
            endpoints.extend(page.get('VpcEndpoints', []))
        return endpoints

    def getAllVpcEndpoints(self):
        """Every VPC endpoint of the region (no tag filter: an untagged endpoint
        still serves a tagged VPC). Returns (endpoints, None) or (None, errorCode)."""
        try:
            endpoints = []
            paginator = self.ec2Client.get_paginator('describe_vpc_endpoints')
            for page in paginator.paginate():
                endpoints.extend(page.get('VpcEndpoints', []))
            return endpoints, None
        except botocore.exceptions.ClientError as e:
            return None, e.response['Error']['Code']

    def getVpnConnections(self):
        """DescribeVpnConnections is not paginated and returns every connection."""
        kwargs = {}
        if self.tags:
            kwargs['Filters'] = self.tags
        return self.ec2Client.describe_vpn_connections(**kwargs).get('VpnConnections', [])

    def getEndpointPolicySupport(self, serviceNames):
        """({serviceName: VpcEndpointPolicySupported}, errorCode|None). Unknown /
        unavailable service names are looked up one by one so one bad name does
        not hide the rest."""
        names = sorted({n for n in serviceNames if n})
        support, error = {}, None

        def lookup(batch):
            out = {}
            paginator = self.ec2Client.get_paginator('describe_vpc_endpoint_services')
            for page in paginator.paginate(ServiceNames=batch):
                for d in page.get('ServiceDetails', []):
                    out[d.get('ServiceName')] = d.get('VpcEndpointPolicySupported')
            return out

        for i in range(0, len(names), 100):
            batch = names[i:i+100]
            try:
                support.update(lookup(batch))
            except botocore.exceptions.ClientError as e:
                code = e.response['Error']['Code']
                if code != 'InvalidServiceName':
                    error = code
                    continue
                for name in batch:
                    try:
                        support.update(lookup([name]))
                    except botocore.exceptions.ClientError as e2:
                        error = e2.response['Error']['Code']
        return support, error

    def getNetworkInterfaces(self):
        enis = []
        paginator = self.ec2Client.get_paginator('describe_network_interfaces')
        for page in paginator.paginate():
            enis.extend(page.get('NetworkInterfaces', []))
        return enis

    def getChartGenCost(self):
        '''
        Generate Chart by EC2 Instance Type & Region
        Provide customer insight on percentage of older generation EC2 Instance Type
        '''
        if not CostExplorer.enabled():
            return
        def get_next_gen(instance_family):
            # Extract the numeric part from the instance family
            numeric_part = re.search(r'\d+', instance_family)
            if numeric_part:
                numeric_value = int(numeric_part.group())
                new_numeric_value = numeric_value + 1
                new_instance_family = re.sub(r'\d+', str(new_numeric_value), instance_family)
            else:
                # If no numeric part is found, assume it's the first generation
                new_instance_family = instance_family + '1'

            return new_instance_family

        # Define the time period for the this month
        end_date = datetime.now()
        start_date = end_date - timedelta(days=30)
        time_period = {
            'Start': start_date.strftime('%Y-%m-%d'),
            'End': end_date.strftime('%Y-%m-%d')
        }

        # Get the cost data for EC2 instances, grouped by instance type and region
        ec2_response = {}
        
        try:
            # Account-wide query (grouped by REGION): sent once, every region reads it.
            ec2_response = CostExplorer.call(self.ceClient, 'get_cost_and_usage',
            TimePeriod=time_period,
            Granularity='MONTHLY',
            Metrics=['UnblendedCost'],
            GroupBy=[
                {
                    'Type': 'DIMENSION',
                    'Key': 'INSTANCE_TYPE'
                },
                {
                    'Type': 'DIMENSION',
                    'Key': 'REGION'
                }
            ],
            Filter={
                'Dimensions': {
                    'Key': 'SERVICE',
                    'Values': ['Amazon Elastic Compute Cloud - Compute']
                }
            }
        )
            
        except botocore.exceptions.ClientError as e:
            ecode = e.response['Error']['Code']
            emsg = e.response['Error']['Message']
            print(ecode, emsg)
        except Exception as e:
            print('Cost and Usage API call is getting the following error:')
            print(e)

        if not ec2_response:
            return # Simply end this function if ec2_response did not return with a proper response
        
        region_instance_dict = dict()

        # Print the cost for each instance family and region
        for result in ec2_response['ResultsByTime']:
            for group in result['Groups']:
                instance_type = group['Keys'][0]
                region = group['Keys'][1]
                cost = float(group['Metrics']['UnblendedCost']['Amount'])

                if instance_type == 'NoInstanceType':
                    continue

                instance_family = instance_type.split('.')[0]

                if region not in region_instance_dict:
                    region_instance_dict[region] = dict()
                
                if instance_family not in region_instance_dict[region]:
                    region_instance_dict[region][instance_family] = {'latest_gen' : True, 'cost': 0}

                region_instance_dict[region][instance_family]['cost'] += cost

        if self.region not in region_instance_dict.keys():
            return
        else:
            instance_dict = region_instance_dict.get(self.region, None)

        # Get all available instance types
        all_instance_types = []
        response = self.ec2Client.describe_instance_types()
        all_instance_types.extend(response['InstanceTypes'])

        while 'NextToken' in response:
            response = self.ec2Client.describe_instance_types(NextToken=response['NextToken'])
            all_instance_types.extend(response['InstanceTypes'])

        for instance, metadata in instance_dict.items():
            latest_gen = instance
            has_next_gen = True
            while has_next_gen:
                instance_type_to_check = get_next_gen(latest_gen)
                if instance_type_to_check in [instance_type['InstanceType'].split('.')[0] for instance_type in all_instance_types]:
                    latest_gen = instance_type_to_check
                else:
                    has_next_gen = False
        
            if latest_gen != instance:
                metadata['latest_gen'] = False
        
        formatted_instance_dict = dict()
        for instance_family, metadata in instance_dict.items():
            if metadata['latest_gen']:
                formatted_instance_dict[instance_family] = metadata['cost']
            else:
                formatted_instance_dict[f'[PREV GEN] {instance_family}'] = metadata['cost']
        self.chartGen = formatted_instance_dict

        return self.chartGen

    def advise(self):
        objs = {}
        secGroups = {}
        
        # Regional-level checks (EBS encryption by default, service quotas)
        _pi('EC2::Regional Checks')
        obj = Ec2Regional(self.ec2Client, self.compOptClient, self.rbinClient)
        obj.run(self.__class__)
        objs['EC2::Regional'] = obj.getInfo()
        
        # compute optimizer checks
        hasRunComputeOpt = Config.get(acctKey('EC2_HasRunComputeOpt'), False)
        if hasRunComputeOpt == False:
            try:
                compOptPath = "/aws/service/global-infrastructure/regions/" + self.region + "/services/compute-optimizer";
                compOptCheck = self.ssmClient.get_parameters_by_path(
                    Path = compOptPath    
                )
                
                if 'Parameters' in compOptCheck and len(compOptCheck['Parameters']) > 0:
                    _pi('Compute Optimizer Recommendations')
                    obj = Ec2CompOpt(self.compOptClient)
                    obj.run(self.__class__)
                    objs['ComputeOptimizer'] = obj.getInfo()
                    Config.set(acctKey('EC2_HasRunComputeOpt'), True)
                    
            except botocore.exceptions.ClientError as e:
                ecode = e.response['Error']['Code']
                emsg = e.response['Error']['Message']
                print(ecode, emsg)     
            except Exception as e:
                print(e)
                print("!!! Skipping compute optimizer check for <" + self.region + ">")
            
        
        #EC2 Cost Explorer checks
        hasRunRISP = Config.get(acctKey('EC2_HasRunRISP'), False)
        if hasRunRISP == False:
            # With --skip-cost-explorer the checks send nothing and say "Not evaluated".
            _pi('Cost Explorer Recommendations')
            obj = Ec2CostExplorerRecs(self.ceClient)
            obj.run(self.__class__)
    
            objs['CostExplorer'] = obj.getInfo()
            Config.set(acctKey('EC2_HasRunRISP'), True)
        
        # EC2 instance checks
        instances = self.getResources()
        instancesById = {}
        for instanceArr in instances:
            for instanceData in instanceArr['Instances']:
                instancesById[instanceData['InstanceId']] = instanceData

                _pi('EC2', instanceData['InstanceId'])
                obj = Ec2Instance(instanceData,self.ec2Client, self.cwClient)
                obj.run(self.__class__)

                objs[f"EC2::{instanceData['InstanceId']}"] = obj.getInfo()
                self.setChartData(obj.getChartData())

                ## Gather SecGroups in dict first to prevent check same sec groups multiple time
                instanceSG = self.getEC2SecurityGroups(instanceData)
                for group in instanceSG:
                    secGroups[group['GroupId']] = group


        #EBS checks
        volumes = self.getEBSResources()
        for volume in volumes:
            _pi('EBS', volume['VolumeId'])
            obj = Ec2EbsVolume(volume,self.ec2Client, self.cwClient, instancesById)
            obj.run(self.__class__)
            objs[f"EBS::{volume['VolumeId']}"] = obj.getInfo()

        #EBS Snapshots
        _pi('EBS::Snapshots')
        volume_ids = [volume['VolumeId'] for volume in volumes]
        obj = Ec2EbsSnapshot(volume_ids, self.ec2Client)

        obj.run(self.__class__)
        objs["EBS::Snapshots"] = obj.getInfo()

        selfAccount = (Config.get('stsInfo', {}) or {}).get('Account')

        # Self-owned AMIs (also used to label AMI backing snapshots)
        amiKeys = [k for k in ('ec2AmiPublic', 'ec2AmiSharedExternally') if self._ruleSelected(k)]
        images = None
        if amiKeys:
            try:
                images = self.getSelfImages()
            except botocore.exceptions.ClientError as e:
                code = e.response['Error']['Code']
                _warn("Unable to list self-owned AMIs ({})".format(code))
                objs["AMI::unavailable"] = {'results': {k: [0, f"Unable to evaluate ({code})"] for k in amiKeys}, 'info': {}}
            if images:
                amiPerms = {}
                amiOrgCtx = None
                if self._ruleSelected('ec2AmiSharedExternally'):
                    amiPerms = self.getImageLaunchPermissions(images)
                    amiOrgCtx = self.getOrgContext()
                for image in images:
                    _pi('EC2::AMI', image['ImageId'])
                    obj = Ec2Ami(image, amiPerms.get(image['ImageId']), selfAccount, amiOrgCtx)
                    obj.run(self.__class__)
                    objs[f"AMI::{image['ImageId']}"] = obj.getInfo()

        # Per-snapshot checks (sharing: one describe_snapshot_attribute per
        # snapshot - only fetched when that check is selected)
        snapKeys = [k for k in ('ebsSnapshotSharedExternally', 'ebsSnapshotUnencrypted') if self._ruleSelected(k)]
        if snapKeys:
            try:
                snapshots = self.getSelfSnapshots()
            except botocore.exceptions.ClientError as e:
                code = e.response['Error']['Code']
                _warn("Unable to list EBS snapshots ({})".format(code))
                objs["EBSSnapshot::unavailable"] = {'results': {k: [0, f"Unable to evaluate ({code})"] for k in snapKeys}, 'info': {}}
                snapshots = []
            if snapshots:
                permsById = {}
                orgCtx = None
                if self._ruleSelected('ebsSnapshotSharedExternally'):
                    permsById = {snap['SnapshotId']: perms for snap, perms in self.getSnapshotSharing(snapshots)}
                    orgCtx = self.getOrgContext()
                backing = {}
                for image in images or []:
                    for bdm in image.get('BlockDeviceMappings', []) or []:
                        sid = (bdm.get('Ebs') or {}).get('SnapshotId')
                        if sid:
                            backing.setdefault(sid, []).append(image['ImageId'])
                for snap in snapshots:
                    _pi('EBS::Snapshot', snap['SnapshotId'])
                    obj = Ec2EbsSnapshotSharing(snap, permsById.get(snap['SnapshotId']), selfAccount, orgCtx,
                                                backing.get(snap['SnapshotId']))
                    obj.run(self.__class__)
                    objs[f"EBSSnapshot::{snap['SnapshotId']}"] = obj.getInfo()

        # Launch template user data
        ltKeys = [k for k in ('ec2UserDataSecrets', 'ec2LaunchTemplatePublicIp') if self._ruleSelected(k)]
        if ltKeys:
            try:
                templates = self.getLaunchTemplates()
            except botocore.exceptions.ClientError as e:
                code = e.response['Error']['Code']
                _warn("Unable to list launch templates ({})".format(code))
                objs["LaunchTemplate::unavailable"] = {'results': {k: [0, f"Unable to evaluate ({code})"] for k in ltKeys}, 'info': {}}
                templates = []
            for lt in templates:
                _pi('EC2::Launch Template', lt['LaunchTemplateId'])
                obj = Ec2LaunchTemplate(lt, self.ec2Client)
                obj.run(self.__class__)
                objs[f"LaunchTemplate::{lt['LaunchTemplateId']}"] = obj.getInfo()

        # VPC endpoint policies
        epKeys = [k for k in ('vpcEndpointPolicyFullAccess', 'vpcEndpointSingleAz') if self._ruleSelected(k)]
        if epKeys:
            try:
                endpoints = self.getVpcEndpoints()
            except botocore.exceptions.ClientError as e:
                code = e.response['Error']['Code']
                _warn("Unable to list VPC endpoints ({})".format(code))
                objs["VPCEndpoint::unavailable"] = {'results': {k: [0, f"Unable to evaluate ({code})"] for k in epKeys}, 'info': {}}
                endpoints = []
            if endpoints:
                support, supportErr = self.getEndpointPolicySupport([ep.get('ServiceName') for ep in endpoints])
                for ep in endpoints:
                    _pi('VPC::Endpoint', ep['VpcEndpointId'])
                    obj = Ec2VpcEndpoint(ep, support.get(ep.get('ServiceName')), supportErr)
                    obj.run(self.__class__)
                    objs[f"VPCEndpoint::{ep['VpcEndpointId']}"] = obj.getInfo()

        # Internal-tier managed-service interfaces (RDS / ElastiCache / ECS) in public subnets;
        # EC2 instances are evaluated by Ec2Instance
        eniKeys = [k for k in ('ec2InstanceInPublicSubnet', 'sgUnrestrictedEgress') if self._ruleSelected(k)]
        enis = []
        if eniKeys:
            try:
                enis = self.getNetworkInterfaces()
            except botocore.exceptions.ClientError as e:
                code = e.response['Error']['Code']
                _warn("Unable to list network interfaces ({})".format(code))
                objs["ENI::unavailable"] = {'results': {k: [0, f"Unable to evaluate ({code})"] for k in eniKeys}, 'info': {}}
        if self._ruleSelected('ec2InstanceInPublicSubnet'):
            routing = None
            for eni in enis:
                kind = classifyEni(eni)
                if kind is None:
                    continue
                if routing is None:
                    routing = getSubnetRouting(self.ec2Client)
                _pi('EC2::Network Interface', eni['NetworkInterfaceId'])
                obj = Ec2NetworkInterface(eni, kind, routing)
                obj.run(self.__class__)
                objs[f"ENI::{eni['NetworkInterfaceId']}"] = obj.getInfo()

        # Security groups of managed data stores (RDS / ElastiCache / Redshift / OpenSearch)
        if enis and self._ruleSelected('sgUnrestrictedEgress'):
            for gid, (group, usage) in self.getDataTierSecurityGroups(enis).items():
                _pi('EC2::Data-tier Security Group', gid)
                obj = Ec2DataTierSecGroup(group, usage)
                obj.run(self.__class__)
                objs[f"DataTierSG::{gid}"] = obj.getInfo()

        # Image pipelines (region level)
        if self._ruleSelected('imagebuilderNoPipeline'):
            _pi('EC2::Image Builder')
            obj = Ec2ImageBuilder(self.ibClient, self.ec2Client, list(instancesById.values()))
            obj.run(self.__class__)
            objs['EC2::ImageBuilder'] = obj.getInfo()
        
        
        # ELB checks
        loadBalancers = self.getELB()
        for lb in loadBalancers:
            elbSGList = self.getELBSecurityGroup(lb)
            for group in elbSGList:
                secGroups[group['GroupId']] = group
            
            _pi('ELB::Load Balancer', lb['LoadBalancerName'])
            obj = Ec2ElbCommon(lb, elbSGList, self.elbClient, self.wafv2Client)
            obj.run(self.__class__)
            objs[f"ELB::{lb['LoadBalancerName']}"] = obj.getInfo()
            
        
        # ELB classic checks
        lbClassic = self.getELBClassic()
        for lb in lbClassic:
            _pi('ELB::Load Balancer Classic', lb['LoadBalancerName'])
            obj = Ec2ElbClassic(lb, self.elbClassicClient)
            obj.run(self.__class__)
            objs[f"ELB Classic::{lb['LoadBalancerName']}"] = obj.getInfo()
            
            elbSGList = self.getELBSecurityGroup(lb)
            for group in elbSGList:
                secGroups[group['GroupId']] = group
        
        # ASG checks
        autoScalingGroups = self.getASGResources()
        for group in autoScalingGroups:
            _pi('ASG::Auto Scaling Group', group['AutoScalingGroupName']);
            obj = Ec2AutoScaling(group, self.asgClient, self.elbClient, self.elbClassicClient, self.ec2Client)
            obj.run(self.__class__)
            objs[f"ASG::{group['AutoScalingGroupName']}"] = obj.getInfo()
        
        defaultSGs = self.getDefaultSG()
        if defaultSGs:
            for groupId in defaultSGs.keys():
                if groupId not in secGroups:
                    secGroups[groupId] = defaultSGs[groupId]
                    secGroups[groupId]['inUsed'] = 'False'
            
        # SG checks
        if secGroups:
            for group in secGroups.values():
                _pi('EC2::Security Group', group['GroupId'])
                obj = Ec2SecGroup(group, self.ec2Client)
                obj.run(self.__class__)
                
                objs[f"SG::{group['GroupId']}"] = obj.getInfo()
        
        # EIP checks    
        eips = self.getEIPResources()
        for eip in eips:
            _pi('Elastic IP Recommendations', eip['PublicIp'])
            obj = Ec2EIP(eip)
            obj.run(self.__class__)
            objs[f"ElasticIP::{eip['AllocationId']}"] = obj.getInfo()
            
        # VPC Checks
        vpcs = self.getVpcs()
        flowLogs = self.getFlowLogs()
        vpcRouting, allEndpoints, allEndpointsErr = None, None, None
        if vpcs and (self._ruleSelected('vpcNoGatewayEndpoints') or self._ruleSelected('ssmVpcEndpointsMissing')):
            vpcRouting = getSubnetRouting(self.ec2Client)
            allEndpoints, allEndpointsErr = self.getAllVpcEndpoints()
        vpcInstances = list(instancesById.values()) if self._ruleSelected('ssmVpcEndpointsMissing') else None
        # SSM managed instances: read once here, used by ssmVpcEndpointsMissing (agents
        # Online through centralized endpoints) and by the per-instance SSM checks below.
        ssmManagedSet = self.getSSMManagedInstances()
        vpcPing = getattr(self, 'ssmPingStatus', None) if ssmManagedSet is not None else None
        peerRouting = None
        if vpcs and self._ruleSelected('vpcPeeringFullRoute'):
            # reuse the route tables getSubnetRouting already read in this scan (for the VPC
            # or the instance checks), when it ran and succeeded; otherwise read them here
            routingCtx = vpcRouting or Config.get(acctKey('ec2::subnetRouting::' + str(self.ec2Client.meta.region_name)), None)
            routeTables = (routingCtx or {}).get('_routeTables')
            peerRouting = getPeerRouteContext(self.ec2Client, vpcs, routeTables)
        for vpc in vpcs:
            _pi('VPC::Virtual Private Cloud', vpc['VpcId'])
            obj = Ec2Vpc(vpc, flowLogs, self.ec2Client, vpcRouting, allEndpoints, allEndpointsErr, selfAccount,
                         vpcInstances, peerRouting, vpcPing)
            obj.run(self.__class__)
            objs[f"VPC::{vpc['VpcId']}"] = obj.getInfo()
            
        # Site-to-Site VPN tunnel options
        vpnKeys = [k for k in ('vpnWeakTunnelCrypto', 'vpnTunnelDown') if self._ruleSelected(k)]
        if vpnKeys:
            try:
                vpns = self.getVpnConnections()
            except botocore.exceptions.ClientError as e:
                code = e.response['Error']['Code']
                _warn("Unable to list VPN connections ({})".format(code))
                objs["VPN::unavailable"] = {'results': {k: [0, f"Unable to evaluate ({code})"] for k in vpnKeys}, 'info': {}}
                vpns = []
            for vpn in vpns:
                if vpn.get('State') in ('deleting', 'deleted'):
                    continue
                _pi('VPC::VPN Connection', vpn['VpnConnectionId'])
                obj = Ec2VpnConnection(vpn)
                obj.run(self.__class__)
                objs[f"VPN::{vpn['VpnConnectionId']}"] = obj.getInfo()

        # NACL Checks
        nacls = self.getNetworkACLs()
        for nacl in nacls:
            _pi('NACL::Network ACL', nacl['NetworkAclId'])
            obj = Ec2NACL(nacl, self.ec2Client)
            obj.run(self.__class__)
            objs[f"NACL::{nacl['NetworkAclId']}"] = obj.getInfo()
        
        
        # Key Pair Checks
        keyPairs = self.getKeyPairs()
        instanceKeyNames = self.getInstanceKeyNames(instances)
        for kp in keyPairs:
            _pi('EC2::Key Pair', kp['KeyName'])
            obj = Ec2KeyPair(kp, instanceKeyNames)
            obj.run(self.__class__)
            objs[f"KeyPair::{kp['KeyName']}"] = obj.getInfo()
        
        # SSM Managed Instance Checks (ssmManagedSet read before the VPC checks)
        # If the managed-instance lookup failed (getSSMManagedInstances returns
        # None) EC2SSMNotManaged is skipped to avoid false positives;
        # ec2InstanceWithKeyPair then reports "Unable to evaluate".
        # selfManagedDataStoreOnEc2 and EC2LikelySelfManagedMessaging share the
        # instance's security groups and one SSM Inventory read (Ec2SSM).
        needSgs = (self._ruleSelected('selfManagedDataStoreOnEc2')
                   or self._ruleSelected('EC2LikelySelfManagedMessaging'))
        if (ssmManagedSet is not None or self._ruleSelected('ec2InstanceWithKeyPair')
                or self._ruleSelected('ec2SshdRunning') or needSgs):
            for instanceArr in instances:
                for instanceData in instanceArr['Instances']:
                    if instanceData['State']['Name'] not in ('running', 'stopped'):
                        continue
                    _pi('EC2::SSM Check', instanceData['InstanceId'])
                    instSgs, instSgError = (self.getInstanceAllSecurityGroups(instanceData)
                                            if needSgs else (None, None))
                    obj = Ec2SSM(instanceData['InstanceId'], ssmManagedSet, instanceData,
                                 getattr(self, 'ssmError', None), getattr(self, 'ssmPingStatus', None),
                                 self.ssmClient, getattr(self, 'ssmPlatform', None),
                                 instSgs, instSgError)
                    obj.run(self.__class__)
                    objs[f"SSM::{instanceData['InstanceId']}"] = obj.getInfo()
        
        chartGenCost = self.getChartGenCost()
        if chartGenCost:
            self.setChartData({"EC2 Instance Family Pricing": chartGenCost})

        return objs