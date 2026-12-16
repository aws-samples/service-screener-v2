import botocore

from utils.Tools import _pi
from services.Service import Service

from services.dms.drivers.DmsEndpoint import DmsEndpoint
from services.dms.drivers.DmsReplicationInstance import DmsReplicationInstance
from services.dms.drivers.DmsReplicationTask import DmsReplicationTask


class Dms(Service):
    """
    AWS Database Migration Service scanner.

    Discovers every DMS endpoint, replication instance and replication task in
    the region and runs the per-resource checks in DmsEndpoint,
    DmsReplicationInstance and DmsReplicationTask.

    Hydration calls (all read-only):
      - describe_endpoints               (paginated)
      - describe_replication_instances   (paginated)
      - describe_replication_tasks       (paginated, WithoutSettings=False)
      - ec2:describe_security_groups     (one call per region, only when a
                                          replication instance is publicly accessible;
                                          per-id retry when one group id no longer exists)
      - list_tags_for_resource           (only when --tags filtering is requested)
    """

    ACCESS_DENIED_CODES = (
        'AccessDenied', 'AccessDeniedException', 'AccessDeniedFault', 'AuthorizationError',
        'UnrecognizedClientException', 'UnauthorizedOperation',
    )
    SG_NOT_FOUND_CODES = ('InvalidGroup.NotFound', 'InvalidGroupId.Malformed')

    def __init__(self, region):
        super().__init__(region)
        ssBoto = self.ssBoto
        self.dmsClient = ssBoto.client('dms', config=self.bConfig)
        self.ec2Client = ssBoto.client('ec2', config=self.bConfig)

    def _describeAll(self, op, listKey, idKey, **kwargs):
        items = []
        try:
            paginator = self.dmsClient.get_paginator(op)
            for page in paginator.paginate(**kwargs):
                items.extend(page.get(listKey, []) or [])
        except botocore.exceptions.ClientError as e:
            self._logClientError(op, e)
            return []
        except botocore.exceptions.EndpointConnectionError as e:
            print(f"DMS not available in region {self.region}: {e}")
            return []
        return [i for i in items if i.get(idKey)]

    def _filterByTags(self, items, arnKey, idKey):
        if not self.tags:
            return items
        filtered = []
        for item in items:
            try:
                resp = self.dmsClient.list_tags_for_resource(ResourceArn=item.get(arnKey))
            except botocore.exceptions.ClientError as e:
                ## Tags unknown -> cannot prove the resource matches the filter.
                self._logClientError(f"list_tags_for_resource({item.get(idKey)})", e)
                continue
            tags = [{'Key': t.get('Key'), 'Value': t.get('Value')}
                    for t in resp.get('TagList', []) or []]
            if self.resourceHasTags(tags):
                filtered.append(item)
        return filtered

    def getResources(self):
        endpoints = self._describeAll('describe_endpoints', 'Endpoints', 'EndpointIdentifier')
        return self._filterByTags(endpoints, 'EndpointArn', 'EndpointIdentifier')

    def getReplicationInstances(self):
        items = self._describeAll('describe_replication_instances', 'ReplicationInstances',
                                  'ReplicationInstanceIdentifier')
        return self._filterByTags(items, 'ReplicationInstanceArn', 'ReplicationInstanceIdentifier')

    def getReplicationTasks(self):
        items = self._describeAll('describe_replication_tasks', 'ReplicationTasks',
                                  'ReplicationTaskIdentifier', WithoutSettings=False)
        return self._filterByTags(items, 'ReplicationTaskArn', 'ReplicationTaskIdentifier')

    def getSecurityGroups(self, groupIds):
        """{GroupId: group} for the given ids, or None when they cannot be read."""
        if not groupIds:
            return {}
        groups = {}
        try:
            paginator = self.ec2Client.get_paginator('describe_security_groups')
            for page in paginator.paginate(GroupIds=sorted(groupIds)):
                for g in page.get('SecurityGroups', []) or []:
                    groups[g.get('GroupId')] = g
        except botocore.exceptions.ClientError as e:
            if e.response.get('Error', {}).get('Code') in self.SG_NOT_FOUND_CODES:
                ## One stale id fails the whole batch call: look up each id alone.
                return self._getSecurityGroupsOneByOne(groupIds)
            self._logClientError('ec2:describe_security_groups', e)
            return None
        except botocore.exceptions.EndpointConnectionError as e:
            print(f"EC2 not available in region {self.region}: {e}")
            return None
        return groups

    def _getSecurityGroupsOneByOne(self, groupIds):
        """Per-id fallback. A missing group is left out (it admits no traffic);
        any other error means the groups cannot be read (None)."""
        groups = {}
        for gid in sorted(groupIds):
            try:
                resp = self.ec2Client.describe_security_groups(GroupIds=[gid])
            except botocore.exceptions.ClientError as e:
                if e.response.get('Error', {}).get('Code') in self.SG_NOT_FOUND_CODES:
                    continue
                self._logClientError(f'ec2:describe_security_groups({gid})', e)
                return None
            for g in resp.get('SecurityGroups', []) or []:
                groups[g.get('GroupId')] = g
        return groups

    def advise(self):
        objs = {}

        for ep in self.getResources():
            name = ep.get('EndpointIdentifier')
            try:
                _pi('DMS', f"Endpoint: {name}")
                obj = DmsEndpoint(ep, self.dmsClient)
                obj.run(self.__class__)
                objs[f"Endpoint::{name}"] = obj.getInfo()
                del obj
            except Exception as e:
                print(f"Error processing DMS endpoint {name}: {e}")

        instances = self.getReplicationInstances()
        publicSgIds = set()
        for inst in instances:
            if inst.get('PubliclyAccessible'):
                publicSgIds.update(DmsReplicationInstance.activeSecurityGroupIds(inst))
        securityGroups = self.getSecurityGroups(publicSgIds)

        for inst in instances:
            name = inst.get('ReplicationInstanceIdentifier')
            try:
                _pi('DMS', f"ReplicationInstance: {name}")
                obj = DmsReplicationInstance(inst, securityGroups)
                obj.run(self.__class__)
                objs[f"ReplicationInstance::{name}"] = obj.getInfo()
                del obj
            except Exception as e:
                print(f"Error processing DMS replication instance {name}: {e}")

        for task in self.getReplicationTasks():
            name = task.get('ReplicationTaskIdentifier')
            try:
                _pi('DMS', f"ReplicationTask: {name}")
                obj = DmsReplicationTask(task)
                obj.run(self.__class__)
                objs[f"ReplicationTask::{name}"] = obj.getInfo()
                del obj
            except Exception as e:
                print(f"Error processing DMS replication task {name}: {e}")

        return objs

    def _logClientError(self, where, error):
        code = error.response.get('Error', {}).get('Code', 'Unknown')
        if code in self.ACCESS_DENIED_CODES:
            return
        msg = error.response.get('Error', {}).get('Message', str(error))
        print(f"DMS {where}: {code} - {msg}")
