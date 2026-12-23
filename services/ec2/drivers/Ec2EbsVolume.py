import boto3
import botocore
import datetime

from utils.Config import Config
from services.Service import Service

from services.Evaluator import Evaluator


def volumeSnapshots(evaluator, ec2Client, volumeId):
    """describe_snapshots(Filters=[volume-id = volumeId]). Ec2EbsVolume and
    Ec2Instance (root volume) ask for the same volume, so it is read once per scan."""
    return evaluator._sharedMemo(
        ('ec2', ec2Client.meta.region_name, 'describe_snapshots', ('volume-id', volumeId)),
        lambda: ec2Client.describe_snapshots(
            Filters=[
                {
                    'Name': 'volume-id',
                    'Values': [volumeId]
                }
            ]
        ))

class Ec2EbsVolume(Evaluator):
    OLDGENBLOCK = ('gp2', 'io1')
    
    def __init__(self, ebsVolumeData,ec2Client,cwClient,instancesById=None):
        super().__init__()
        self.ec2Client = ec2Client
        self.ebsVolumeData = ebsVolumeData
        self.cwClient = cwClient
        self.instancesById = instancesById or {}

        self._resourceName = ebsVolumeData['VolumeId']

        self.setCreateTimeDeltaInDays()
        self.init()
        
    # helper functions
    def setCreateTimeDeltaInDays(self):
        launchTimeData = self.ebsVolumeData['CreateTime']
        
        timeDelta = datetime.datetime.now().timestamp() - launchTimeData.timestamp()
        launchDay = int(timeDelta / (60*60*24))
        
        self.launchTimeDeltaInDays = launchDay
    
    #check functions
    def _checkEBSIops(self):
        volume_id = self.ebsVolumeData['VolumeId']
        volume_type = self.ebsVolumeData['VolumeType']
        # gp2 is under new gen check hence ignore. gp3a / io2a are the Adaptive
        # Volume types (re:Invent 2026): io2a is checked like io2; gp3a has no
        # 3000 IOPS baseline, so any provisioned IOPS can be right-sized.
        if volume_type not in ('io1', 'io2', 'io2a', 'gp3', 'gp3a'):
            return
        provisioned_iops = self.ebsVolumeData.get('Iops')
        if not provisioned_iops:
            return
        # print(f"Checking IOPS for volume: {volume_id} (Type: {volume_type}) with provisioned IOPS ({iops})")

        metrics = ['VolumeReadOps', 'VolumeWriteOps']
        total_iops = 0
        max_iops = 0

        check_days = 7 # number of days checked
        period = 60 * 60 # 1hr interval
        end_time = datetime.datetime.now()
        start_time = end_time - datetime.timedelta(days=check_days)

        for metric in metrics:
            response = self.cwClient.get_metric_statistics(
                Namespace='AWS/EBS',
                MetricName=metric,
                Dimensions=[
                    {'Name': 'VolumeId', 'Value': volume_id}
                ],
                StartTime=start_time,
                EndTime=end_time,
                Period=period,
                Statistics=['Sum']
            )

            # Sum up the IOPS from read and write operations
            for datapoint in response['Datapoints']:
                total_iops += datapoint['Sum']
                max_iops = max(max_iops, datapoint['Sum']/period)
        
        average_iops = total_iops / (check_days * 24 * 60 * 60)
        # print(f"Average IOPS for volume {volume_id}: {average_iops:.2f}")
        if average_iops > provisioned_iops * 0.9: # 90% threshold
            self.results['EBSHighUtilization'] = [-1, '']
            return
        
        if volume_type == 'gp3':
            if provisioned_iops > 3000: # baseline, can't further right size
                if max_iops < provisioned_iops * 0.5:
                    self.results['EBSRightSizing'] = [-1, '']
            return

        if volume_type == 'gp3a':
            if max_iops < provisioned_iops * 0.5:
                self.results['EBSRightSizing'] = [-1, '']
            return
        
        return



    def _checkEBSAttachedStoppedEC2(self):
        if not self.ebsVolumeData['Attachments']:
            return
        
        for attachment in self.ebsVolumeData['Attachments']:
            instance_id = attachment['InstanceId']

            # Ec2.advise() already fetched every instance once before processing
            # volumes - reuse it instead of describe_instances per volume.
            # Fall back to a direct call only if the instance isn't in that map
            # (e.g. filtered out by a tag filter that didn't apply to volumes).
            instanceData = self.instancesById.get(instance_id)
            if instanceData is not None:
                instance_state = instanceData['State']['Name']
            else:
                instance_response = self.ec2Client.describe_instances(InstanceIds=[instance_id])
                instance_state = instance_response['Reservations'][0]['Instances'][0]['State']['Name']

            # all ec2 attached have to be in stopped/stopping state
            if instance_state not in ('stopped', 'stopping'):
                return

        self.results['EBSStoppedInstance'] = [-1, '']
        return

    def _checkEncryptedBlock(self):
        if self.ebsVolumeData['Encrypted']:
            self.results['EBSEncrypted'] = [1,self.ebsVolumeData['Encrypted']]
        else:
            self.results['EBSEncrypted'] = [-1,self.ebsVolumeData['Encrypted']]
        
        return
    
    
    def _checkNewGenBlock(self):
        if self.ebsVolumeData['VolumeType'] in self.OLDGENBLOCK:
            self.results['EBSNewGen'] = [-1,self.ebsVolumeData['VolumeType']]
        else:
            self.results['EBSNewGen'] = [1,self.ebsVolumeData['VolumeType']]
            
        return
    
    def _checkBlockInUse(self):
        if self.ebsVolumeData['State'] == 'in-use':
            self.results['EBSInUse'] = [1,self.ebsVolumeData['State']]
        else:
            self.results['EBSInUse'] = [-1,self.ebsVolumeData['State']]
            
        return
    
    def _checkSnapshot(self):
        snapshotData = volumeSnapshots(self, self.ec2Client, self.ebsVolumeData['VolumeId'])
        
        if len(snapshotData['Snapshots']) > 0:
            self.hasFastSnapshot(snapshotData['Snapshots'])

            # DescribeSnapshots does not return snapshots in date order - use the newest
            snapshotStartTime = max(snap['StartTime'] for snap in snapshotData['Snapshots'])
            timeDelta = datetime.datetime.now().timestamp() - snapshotStartTime.timestamp()
            launchDay = int(timeDelta / (60*60*24))
            
            if launchDay > 7:
                self.results['EBSUpToDateSnapshot'] = [-1,'']
            else:
                return
        else:
            self.results['EBSSnapshot'] = [-1, self.ebsVolumeData.get('SnapshotId') or self.ebsVolumeData.get('VolumeId', '')] 
        
        return
    
    def hasFastSnapshot(self, snapshots):
        items = [snapshot['SnapshotId'] for snapshot in snapshots]

        filterData = [{
            'Name': 'snapshot-id',
            'Values': items
        }]
        
        result = self.ec2Client.describe_fast_snapshot_restores(
            Filters=filterData
        )

        fastSnapshots = result.get('FastSnapshotRestores')
        
        items = []
        if len(fastSnapshots) > 0:
            items = list(set(snapshot['SnapshotId'] for snapshot in fastSnapshots))
            self.results['EBSFastSnapshot'] = [-1, ('|').join(items)] 
        
        return
    
    def _checkLowEBSLowUtilization(self):
        cwClient = self.cwClient
        verifyDay = 7
        
        #if created within the last 7 days, ignore this check
        if self.launchTimeDeltaInDays < verifyDay:
            return
        
        
        dimensions = [
            {
                'Name': 'VolumeId',
                'Value': self.ebsVolumeData['VolumeId']
            }
        ]
        
        #check volume read ops
        readOpsResult = cwClient.get_metric_statistics(
            Dimensions=dimensions,
            Namespace='AWS/EBS',
            MetricName='VolumeReadOps',
            StartTime=datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=verifyDay),
            EndTime=datetime.datetime.now(datetime.timezone.utc),
            Period=verifyDay * 24 * 60 * 60,
            Statistics=['Average']
        )
        
        cnt = 0
        readDatapoints = readOpsResult['Datapoints']
        if len(readDatapoints) < verifyDay:
            cnt = verifyDay - len(readDatapoints)
        
        for data in readDatapoints:
            if data['Average'] < 1:
                cnt += 1
        
        if cnt < verifyDay:
            return
        
        #check volume write ops
        writeOpsResult = cwClient.get_metric_statistics(
            Dimensions=dimensions,
            Namespace='AWS/EBS',
            MetricName='VolumeWriteOps',
            StartTime=datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=verifyDay),
            EndTime=datetime.datetime.now(datetime.timezone.utc),
            Period=verifyDay * 24 * 60 * 60,
            Statistics=['Average']
        )
        
        writeDatapoints = writeOpsResult['Datapoints']
        if len(writeDatapoints) < verifyDay:
            cnt = verifyDay - len(writeDatapoints)
        
        for data in writeDatapoints:
            if data['Average'] < 1:
                cnt += 1
        
        if cnt < verifyDay:
            return
        
        #if read nor write exit due to decent utilization, then flag this
        self.results['EBSLowUtilization'] = [-1, '']
        return

    # Adaptive Volumes (re:Invent 2026). AWS guidance: use io2a in place of io2;
    # use gp3a for a general purpose volume with more than 250 GB unused. The
    # used space is not visible without the OS, so only large gp3 volumes are
    # named, as a "consider".
    GP3A_MIN_SIZE_GIB = 500

    def _modelHasVolumeField(self, field):
        """True when this botocore's ec2 model has Volume.<field>. Older models
        (botocore < 1.44.16) drop the field from describe_volumes silently, so
        a missing value would otherwise read as 'not configured'."""
        try:
            return field in self.ec2Client.meta.service_model.shape_for('Volume').members
        except Exception:
            return False

    def _attachedInstance(self):
        """The one instance this volume is attached to (dict from
        instancesById), or None when unattached, multi-attached or unknown."""
        attachments = self.ebsVolumeData.get('Attachments') or []
        if len(attachments) != 1:
            return None, None
        return self.instancesById.get(attachments[0].get('InstanceId')), attachments[0]

    def _checkEBSAdaptiveVolume(self):
        volumeType = self.ebsVolumeData.get('VolumeType')
        size = self.ebsVolumeData.get('Size') or 0
        # Multi-AZ volumes are offered for gp3 and io2 only, and io2a
        # Multi-Attach is not documented: moving these could drop a feature.
        if self.ebsVolumeData.get('MultiAvailabilityZoneConfiguration') or self.ebsVolumeData.get('MultiAttachEnabled'):
            return
        if volumeType in ('gp3a', 'io2a'):
            self.results['EBSAdaptiveVolume'] = [1, volumeType]
        elif volumeType == 'io2':
            self.results['EBSAdaptiveVolume'] = [-1, 'io2 -> io2a: same durability and performance, lower storage cost']
        elif volumeType == 'gp3' and size >= self.GP3A_MIN_SIZE_GIB:
            self.results['EBSAdaptiveVolume'] = [-1, f'gp3 {size} GiB -> consider gp3a if more than 250 GB is unused']
        return

    def _checkEBSTrimDisabled(self):
        """TRIM off on a volume that has snapshots: deleted blocks are still
        copied into every new snapshot. Changing TrimOnAttach takes effect on
        the next attach, and TRIM needs a Nitro instance."""
        if not self._modelHasVolumeField('TrimOnAttach'):
            return
        trim = self.ebsVolumeData.get('TrimOnAttach')
        if trim is None:
            return
        if trim == 'enabled':
            self.results['EBSTrimDisabled'] = [1, 'enabled']
            return
        # TRIM works only on Nitro instances; a Xen instance (t2, m4...) cannot use it.
        for attachment in self.ebsVolumeData.get('Attachments') or []:
            instance = self.instancesById.get(attachment.get('InstanceId')) or {}
            if instance.get('Hypervisor') == 'xen':
                return
        snapshots = volumeSnapshots(self, self.ec2Client, self.ebsVolumeData['VolumeId']).get('Snapshots') or []
        if snapshots:
            self.results['EBSTrimDisabled'] = [-1, f'TrimOnAttach {trim}, {len(snapshots)} snapshot(s)']
        return

    def _checkEBSMultiAZCandidate(self):
        """Info: a gp3/io2 data volume on one stand-alone instance has no copy
        in another AZ. A multi-AZ volume gives RPO 0 in the Region, at extra
        cost and with a standby AZ to choose."""
        if self.ebsVolumeData.get('VolumeType') not in ('gp3', 'io2'):
            return
        if not self._modelHasVolumeField('MultiAvailabilityZoneConfiguration'):
            return
        if self.ebsVolumeData.get('MultiAvailabilityZoneConfiguration'):
            self.results['EBSMultiAZCandidate'] = [1, 'multi-AZ']
            return
        instance, attachment = self._attachedInstance()
        if not instance:
            return
        if attachment.get('Device') and attachment.get('Device') == instance.get('RootDeviceName'):
            return
        tagKeys = {t.get('Key') for t in instance.get('Tags') or []}
        if 'aws:autoscaling:groupName' in tagKeys:
            return
        self.results['EBSMultiAZCandidate'] = [-1, f"data volume on {instance.get('InstanceId')}, single AZ"]
        return

    def _checkEBSVolumeDataClassification(self):
        """Check if EBS volumes have data classification tags"""
        tags = self.ebsVolumeData.get('Tags', [])
        
        if not tags:
            # No tags at all
            self.results['EBSVolumeDataClassification'] = [-1, '']
            return
        
        # Check for common data classification tag keys
        classificationTagKeys = [
            'dataclassification',
            'data-classification', 
            'classification',
            'sensitivity',
            'data-sensitivity',
            'datasensitivity',
            'confidentiality'
        ]
        
        hasClassificationTag = False
        for tag in tags:
            tagKey = tag.get('Key', '').lower()
            if tagKey in classificationTagKeys:
                hasClassificationTag = True
                break
        
        if not hasClassificationTag:
            self.results['EBSVolumeDataClassification'] = [-1, '']
        
        return
