import boto3
import botocore

from services.Evaluator import Evaluator

class Ec2AutoScaling(Evaluator):
    def __init__(self, asg, asgClient, elbClient, elbClassicClient, ec2Client):
        super().__init__()
        self.asg = asg
        self.asgClient = asgClient
        self.elbClient = elbClient
        self.elbClassicClient = elbClassicClient
        self.ec2Client = ec2Client

        self._resourceName = asg['AutoScalingGroupName']

        self.init()

    def _classicLoadBalancers(self):
        """elb describe_load_balancers() (first page, as before) - the same for
        every ASG in the region, so read once per scan."""
        return self._sharedMemo(('elb', self.elbClassicClient.meta.region_name, 'describe_load_balancers'),
                                self.elbClassicClient.describe_load_balancers)

    def _launchTemplateVersions(self, templateId, version):
        """describe_launch_template_versions for one template version; ASGs
        sharing a launch template read it once."""
        return self._sharedMemo(('ec2', self.ec2Client.meta.region_name, 'describe_launch_template_versions',
                                 templateId, version),
                                lambda: self.ec2Client.describe_launch_template_versions(
                                    LaunchTemplateId = templateId,
                                    Versions = [version]
                                ))

    def _launchConfiguration(self, name):
        """describe_launch_configurations for one launch configuration; ASGs (and
        checks) sharing it read it once."""
        return self._sharedMemo(('autoscaling', self.asgClient.meta.region_name, 'describe_launch_configurations', name),
                                lambda: self.asgClient.describe_launch_configurations(
                                    LaunchConfigurationNames = [name]
                                ))

    def _describeImage(self, imageId):
        """describe_images(ImageIds=[imageId]); ASGs using the same AMI read it once
        (a NotFound error is cached and re-raised to each caller)."""
        return self._sharedMemo(('ec2', self.ec2Client.meta.region_name, 'describe_images', ('ImageIds', (imageId,))),
                                lambda: self.ec2Client.describe_images(
                                    ImageIds = [imageId]
                                ))
        
    def _lbNames(self):
        return self.asg.get('LoadBalancerNames') or []

    def _tgArns(self):
        return self.asg.get('TargetGroupARNs') or []

    def  _checkELBHealthCheckWithoutAssociation(self):
        asg = self.asg
        if asg.get('HealthCheckType') == 'ELB' and len(self._lbNames()) == 0 and len(self._tgArns()) == 0:
            self.results['ASGELBHealthCheckValidation'] = [-1, '']
        
        return
    
    def _checkELBHealthCheckEnabled(self):
        asg = self.asg
        
        if (len(self._lbNames()) > 0 or len(self._tgArns()) > 0) and asg.get('HealthCheckType') != 'ELB':
            self.results['ASGELBHealthCheckEnabled'] = [-1, '']
        
        return
    
    def _checkTargetGroupInstancesRemoved(self):
        asg = self.asg
        results = self.asgClient.describe_load_balancer_target_groups(
            AutoScalingGroupName = asg['AutoScalingGroupName']
        )
        
        targetGroups = results.get('LoadBalancerTargetGroups', [])
        for group in targetGroups:
            if group.get('State') == 'Removed':
                self.results['ASGInstancesRemoved'] = [-1, group['State']]
                
        return

    def _describeTargetGroups(self, arns):
        """describe_target_groups for the ASG's target groups. One deleted target
        group fails the whole call with TargetGroupNotFound (aws-samples#212), so
        then read each ARN alone. Returns (groups found, ARNs not found)."""
        try:
            return self.elbClient.describe_target_groups(TargetGroupArns = arns).get('TargetGroups', []), []
        except botocore.exceptions.ClientError as e:
            if e.response['Error']['Code'] != 'TargetGroupNotFound':
                raise
        groups, missing = [], []
        for arn in arns:
            try:
                groups.extend(self.elbClient.describe_target_groups(TargetGroupArns = [arn]).get('TargetGroups', []))
            except botocore.exceptions.ClientError as e:
                if e.response['Error']['Code'] != 'TargetGroupNotFound':
                    raise
                missing.append(arn)
        return groups, missing
    
    def _checkTargetGroupELBAssociation(self):
        arns = self._tgArns()
        if len(arns) == 0:
            return
        
        groups, missing = self._describeTargetGroups(arns)
        if missing:
            # The ASG still points at a deleted target group: it has no load balancer.
            self.results['ASGTargetGroupELBExist'] = [-1, 'Target group not found: ' + ', '.join(missing)]
            return
        
        for group in groups:
            if len(group.get('LoadBalancerArns') or []) == 0:
                self.results['ASGTargetGroupELBExist'] = [-1, '']
                return
        return
    
    def _checkClassicLBAssociation(self):
        names = self._lbNames()
        if len(names) == 0:
            return
        
        result = self._classicLoadBalancers()
        for lb in result.get('LoadBalancerDescriptions', []):
            if lb.get('LoadBalancerName') in names:
                return
            
        self.results['ASGClassicLBExist'] = [-1, names]
        
        return
        
    def _checkAMIExist(self):
        asg = self.asg
        imageId = ''
        
        if 'LaunchConfigurationName' in asg:
            launchConfig = asg['LaunchConfigurationName']
            
            result = self._launchConfiguration(launchConfig)
            
            for config in result['LaunchConfigurations']:
                imageId = config['ImageId']
                
                if config.get('MetadataOptions') is None:
                    self.results['ASGIMDSv2'] = [-1, '']
                else:
                    if config.get('MetadataOptions').get('HttpTokens') == 'optional':
                        self.results['ASGIMDSv2'] = [-1, 'Optional']
                
        elif 'MixedInstancesPolicy' in asg:
            templateInfo = ((asg['MixedInstancesPolicy'].get('LaunchTemplate') or {}).get('LaunchTemplateSpecification') or {})
            templateId = templateInfo.get('LaunchTemplateId')
            tempalteVersion = templateInfo.get('Version', '$Default')
            if not templateId:
                return
            
            try:
                templateResult = self._launchTemplateVersions(templateId, tempalteVersion)
            except botocore.exceptions.ClientError as e:
                # A launch template (or version) can be deleted while an ASG still
                # uses it, the same as a target group (aws-samples#212). The ASG
                # then cannot launch, so report it like a deleted AMI.
                if not e.response['Error']['Code'].startswith('InvalidLaunchTemplate'):
                    raise
                self.results['ASGAMIExist'] = [-1, 'Launch template not found: {} ({})'.format(templateId, tempalteVersion)]
                return
            
            for version in templateResult.get('LaunchTemplateVersions', []):
                data = version.get('LaunchTemplateData') or {}
                imageId = data.get('ImageId')
                if data.get('MetadataOptions') is None:
                    self.results['ASGIMDSv2'] = [-1, '']
                else:
                    if data.get('MetadataOptions').get('HttpTokens') == 'optional':
                        self.results['ASGIMDSv2'] = [-1, 'Optional']
        else:
            return

        if not imageId:
            return
        
        try:
            imgResult = self._describeImage(imageId)
        except botocore.exceptions.ClientError as error:
            if error.response['Error']['Code'] == 'InvalidAMIID.NotFound':
                self.results['ASGAMIExist'] = [-1, imageId]
            else:
                raise(error)
            
        
        return

    def _checkASGMultiAZ(self):
        """Check if Auto Scaling Group is distributed across multiple availability zones"""
        asg = self.asg
        
        # Get availability zones for the ASG
        availabilityZones = asg.get('AvailabilityZones', [])
        
        # Flag if fewer than 2 AZs
        if len(availabilityZones) < 2:
            self.results['ASGMultiAZ'] = [-1, f"{len(availabilityZones)} AZ"]
        
        return
    
    def _checkASGTargetTrackingPolicy(self):
        """Check if Auto Scaling Group uses target tracking scaling policies"""
        asg = self.asg
        asgName = asg['AutoScalingGroupName']
        
        try:
            # Get scaling policies for this ASG
            policiesResp = self.asgClient.describe_policies(
                AutoScalingGroupName=asgName
            )
            
            policies = policiesResp.get('ScalingPolicies', [])
            
            if not policies:
                # No scaling policies at all
                self.results['ASGTargetTrackingPolicy'] = [-1, 'No policies']
                return
            
            # Check if any policy is target tracking
            hasTargetTracking = False
            for policy in policies:
                policyType = policy.get('PolicyType', '')
                if policyType == 'TargetTrackingScaling':
                    hasTargetTracking = True
                    break
            
            if not hasTargetTracking:
                # Has policies but none are target tracking
                self.results['ASGTargetTrackingPolicy'] = [-1, 'No target tracking']
        
        except Exception as e:
            # If we can't check policies, skip
            return

    def _checkASGScalingCooldowns(self):
        """Check if Auto Scaling Group has appropriate scaling cooldown period"""
        asg = self.asg
        defaultCooldown = asg.get('DefaultCooldown', 0)
        # Flag if cooldown is less than 60 seconds (too short or disabled)
        if defaultCooldown < 60:
            self.results['ASGScalingCooldowns'] = [-1, f"{defaultCooldown}s"]
        return

    # ---- Prowler gap (lane L2) ------------------------------------------ #
    def _checkAsgLaunchConfigPublicIp(self):
        """Prowler autoscaling_group_launch_configuration_no_public_ip: the ASG's
        launch configuration sets AssociatePublicIpAddress. Launch templates are
        covered by ec2LaunchTemplatePublicIp."""
        key = 'asgLaunchConfigPublicIp'
        name = self.asg.get('LaunchConfigurationName')
        if not name:
            return
        try:
            configs = self._launchConfiguration(name).get('LaunchConfigurations', [])
        except botocore.exceptions.ClientError as e:
            self.results[key] = [0, f"Unable to evaluate ({e.response['Error']['Code']})"]
            return
        if not configs:
            return
        if any(c.get('AssociatePublicIpAddress') for c in configs):
            self.results[key] = [-1, f"Launch configuration {name} assigns a public IP"]
        else:
            self.results[key] = [1, f"Launch configuration {name} assigns no public IP"]

    def _checkAsgNotUsingLaunchTemplate(self):
        """Prowler autoscaling_group_using_ec2_launch_template: the ASG uses neither a
        launch template nor a mixed instances policy launch template (it uses a
        launch configuration, which gets no new EC2 features)."""
        key = 'asgNotUsingLaunchTemplate'
        asg = self.asg
        mixed = ((asg.get('MixedInstancesPolicy') or {}).get('LaunchTemplate') or {})
        if asg.get('LaunchTemplate') or mixed:
            self.results[key] = [1, 'Launch template']
        else:
            lc = asg.get('LaunchConfigurationName')
            self.results[key] = [-1, f"Launch configuration {lc}" if lc else 'No launch template']

    def _checkAsgCapacityRebalanceDisabled(self):
        """Prowler autoscaling_group_capacity_rebalance_enabled. Capacity Rebalancing
        only acts on Spot Instances, so (unlike Prowler, which evaluates ASGs with
        both classic load balancers and target groups) it is evaluated only for ASGs
        whose mixed instances policy launches Spot capacity."""
        key = 'asgCapacityRebalanceDisabled'
        dist = ((self.asg.get('MixedInstancesPolicy') or {}).get('InstancesDistribution') or {})
        if not dist or dist.get('OnDemandPercentageAboveBaseCapacity', 100) >= 100:
            return
        if self.asg.get('CapacityRebalance'):
            self.results[key] = [1, 'Enabled']
        else:
            self.results[key] = [-1, f"Disabled ({100 - dist.get('OnDemandPercentageAboveBaseCapacity', 100)}% Spot above base)"]

    def _checkAsgSingleInstanceTypePerAz(self):
        """Prowler autoscaling_group_multiple_instance_types: the running instances
        span more than one AZ and use at least two instance types in every AZ.
        An ASG with no instances is informational (Prowler fails it)."""
        key = 'asgSingleInstanceTypePerAz'
        azTypes = {}
        for inst in self.asg.get('Instances', []) or []:
            azTypes.setdefault(inst.get('AvailabilityZone'), set()).add(inst.get('InstanceType'))
        if not azTypes:
            self.results[key] = [0, 'No running instances to evaluate']
            return
        single = sorted(str(az) for az, types in azTypes.items() if len(types) < 2)
        if single:
            self.results[key] = [-1, f"One instance type in {', '.join(single)}"]
        elif len(azTypes) < 2:
            self.results[key] = [-1, f"Instances in one AZ only ({next(iter(azTypes))})"]
        else:
            self.results[key] = [1, f"Multiple instance types in {len(azTypes)} AZs"]
