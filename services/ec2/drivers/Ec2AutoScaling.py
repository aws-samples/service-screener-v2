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
        
    def  _checkELBHealthCheckWithoutAssociation(self):
        asg = self.asg
        if asg['HealthCheckType'] == 'ELB' and len(asg['LoadBalancerNames']) == 0 and len(asg['TargetGroupARNs']) == 0:
            self.results['ASGELBHealthCheckValidation'] = [-1, '']
        
        return
    
    def _checkELBHealthCheckEnabled(self):
        asg = self.asg
        
        if (len(asg['LoadBalancerNames']) > 0 or len(asg['TargetGroupARNs']) > 0) and asg['HealthCheckType'] != 'ELB':
            self.results['ASGELBHealthCheckEnabled'] = [-1, '']
        
        return
    
    def _checkTargetGroupInstancesRemoved(self):
        asg = self.asg
        results = self.asgClient.describe_load_balancer_target_groups(
            AutoScalingGroupName = asg['AutoScalingGroupName']
        )
        
        targetGroups = results['LoadBalancerTargetGroups']
        for group in targetGroups:
            if group['State'] == 'Removed':
                self.results['ASGInstancesRemoved'] = [-1, group['State']]
                
        return
    
    def _checkTargetGroupELBAssociation(self):
        asg = self.asg
        
        if len(asg['TargetGroupARNs']) == 0:
            return
        
        results = self.elbClient.describe_target_groups(
            TargetGroupArns = asg['TargetGroupARNs']
        )
        
        for group in results['TargetGroups']:
            if len(group['LoadBalancerArns']) == 0:
                self.results['ASGTargetGroupELBExist'] = [-1, '']
                return
        return
    
    def _checkClassicLBAssociation(self):
        asg = self.asg
        if len(asg['LoadBalancerNames']) == 0:
            return
        
        result = self._classicLoadBalancers()
        for lb in result['LoadBalancerDescriptions']:
            if lb['LoadBalancerName'] in asg['LoadBalancerNames']:
                return
            
        self.results['ASGClassicLBExist'] = [-1, asg['LoadBalancerNames']]
        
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
            templateInfo = asg['MixedInstancesPolicy']['LaunchTemplate']['LaunchTemplateSpecification']
            templateId = templateInfo['LaunchTemplateId']
            tempalteVersion = templateInfo['Version']
            
            templateResult = self._launchTemplateVersions(templateId, tempalteVersion)
            
            for version in templateResult['LaunchTemplateVersions']:
                imageId = version.get('LaunchTemplateData').get('ImageId')
                if version.get('LaunchTemplateData').get('MetadataOptions') is None:
                    self.results['ASGIMDSv2'] = [-1, '']
                else:
                    if version.get('LaunchTemplateData').get('MetadataOptions').get('HttpTokens') == 'optional':
                        self.results['ASGIMDSv2'] = [-1, 'Optional']
        else:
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
