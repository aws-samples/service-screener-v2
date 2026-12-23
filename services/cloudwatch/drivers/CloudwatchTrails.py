import boto3
import botocore
import constants as _C

from services.Evaluator import Evaluator
from utils.Config import Config
import fnmatch
import re

###### TO DO #####
## Import modules that needed for this driver
## Example
## from services.ec2.drivers.Ec2SecGroup import Ec2SecGroup

###### TO DO #####
## Replace ServiceDriver with

class CloudwatchTrails(Evaluator):
    ## WOMA = without metrics & alarm
    ## "$.userIdentity.type", "=", "Root" 
    ## ==> \$.userIdentity.type\s*=\s*[\'\"]*Root[\'\"']*
    CISMetricsMap = [
        {'trailWOMAroot1': [ 
                ["$.userIdentity.type", "=", "Root"]
            ]
        },
        {'trailWOMAunauthAPI2': [
                ["$.errorCode", "=", r"\*UnauthorizedOperation"], 
                ["$.errorCode", "=", r"AccessDenied\*"]
            ]
        },
        {'trailWOMAnoMFA3': [
                ["$.eventName", "=", "ConsoleLogin"], 
                ["$.additionalEventData.MFAUsed", "!=", "Yes"]
                ## CIS 4.2 also offers a longer form with userIdentity.type /
                ## responseElements.ConsoleLogin; both forms must pass, so only
                ## the two common clauses are required (as Prowler does).
            ]
        },
        {'trailWOMAalarm4': [
                ## CIS 4.4 has no $.eventSource clause, so none is required.
                ["$.eventName", "=", "DeleteGroupPolicy"],
                ["$.eventName", "=", "DeleteRolePolicy"],
                ["$.eventName", "=", "DeleteUserPolicy"],
                ["$.eventName", "=", "PutGroupPolicy"],
                ["$.eventName", "=", "PutRolePolicy"],
                ["$.eventName", "=", "PutUserPolicy"],
                ["$.eventName", "=", "CreatePolicy"],
                ["$.eventName", "=", "DeletePolicy"],
                ["$.eventName", "=", "CreatePolicyVersion"],
                ["$.eventName", "=", "DeletePolicyVersion"],
                ["$.eventName", "=", "AttachRolePolicy"],
                ["$.eventName", "=", "DetachRolePolicy"],
                ["$.eventName", "=", "AttachUserPolicy"],
                ["$.eventName", "=", "DetachUserPolicy"],
                ["$.eventName", "=", "AttachGroupPolicy"],
                ["$.eventName", "=", "DetachGroupPolicy"]
            ]
        },
        {'trailWOMATrail5': [
                ["$.eventName", "=", "CreateTrail"],
                ["$.eventName", "=", "UpdateTrail"],
                ["$.eventName", "=", "DeleteTrail"],
                ["$.eventName", "=", "StartLogging"],
                ["$.eventName", "=", "StopLogging"],
            ]
        },
        {'trailWOMAAuthFail6': [
                ["$.eventName", "=", "ConsoleLogin"],
                ["$.errorMessage", "=", "Failed authentication"]
            ]
        },
        {'trailWOMACMK7': [
                ["$.eventSource", "=", "kms.amazonaws.com"],
                ["$.eventName", "=", "DisableKey"],
                ["$.eventName", "=", "ScheduleKeyDeletion"]
            ]
        },
        {'trailWOMAS3Policy8': [
                ["$.eventSource", "=", "s3.amazonaws.com"],
                ["$.eventName", "=", "PutBucketAcl"],
                ["$.eventName", "=", "PutBucketPolicy"],
                ["$.eventName", "=", "PutBucketCors"],
                ["$.eventName", "=", "PutBucketLifecycle"],
                ["$.eventName", "=", "PutBucketReplication"],
                ["$.eventName", "=", "DeleteBucketPolicy"],
                ["$.eventName", "=", "DeleteBucketCors"],
                ["$.eventName", "=", "DeleteBucketLifecycle"],
                ["$.eventName", "=", "DeleteBucketReplication"]
            ]
        }, #9-14
        {'trailWOMAConfig9': [
                ["$.eventSource", "=", "config.amazonaws.com"],
                ["$.eventName", "=", "StopConfigurationRecorder"],
                ["$.eventName", "=", "DeleteDeliveryChannel"],
                ["$.eventName", "=", "PutDeliveryChannel"],
                ["$.eventName", "=", "PutConfigurationRecorder"]
            ]
        },
        {'trailWOMASecGroup10': [
                ["$.eventName", "=", "AuthorizeSecurityGroupIngress"],
                ["$.eventName", "=", "AuthorizeSecurityGroupEgress"],
                ["$.eventName", "=", "RevokeSecurityGroupIngress"],
                ["$.eventName", "=", "RevokeSecurityGroupEgress"],
                ["$.eventName", "=", "CreateSecurityGroup"],
                ["$.eventName", "=", "DeleteSecurityGroup"]
            ]
        },
        {'trailWOMANACL11': [
                ["$.eventName", "=", "CreateNetworkAcl"],
                ["$.eventName", "=", "CreateNetworkAclEntry"],
                ["$.eventName", "=", "DeleteNetworkAcl"],
                ["$.eventName", "=", "DeleteNetworkAclEntry"],
                ["$.eventName", "=", "ReplaceNetworkAclEntry"],
                ["$.eventName", "=", "ReplaceNetworkAclAssociation"]
            ]
        },
        {'trailWOMAGateway12': [
                ["$.eventName", "=", "CreateCustomerGateway"],
                ["$.eventName", "=", "DeleteCustomerGateway"],
                ["$.eventName", "=", "AttachInternetGateway"],
                ["$.eventName", "=", "CreateInternetGateway"],
                ["$.eventName", "=", "DeleteInternetGateway"],
                ["$.eventName", "=", "DetachInternetGateway"]
            ]
        },
        {'trailWOMARouteTable13': [
                ## CIS 1.4-2.0 4.13 has no $.eventSource clause (3.0+ adds
                ## ec2.amazonaws.com); both forms must pass, so none is required.
                ["$.eventName", "=", "CreateRoute"],
                ["$.eventName", "=", "CreateRouteTable"],
                ["$.eventName", "=", "ReplaceRoute"],
                ["$.eventName", "=", "ReplaceRouteTableAssociation"],
                ["$.eventName", "=", "DeleteRouteTable"],
                ["$.eventName", "=", "DeleteRoute"],
                ["$.eventName", "=", "DisassociateRouteTable"]
            ]
        },
        {'trailWOMAVPC14': [
                ["$.eventName", "=", "CreateVpc"],
                ["$.eventName", "=", "DeleteVpc"],
                ["$.eventName", "=", "ModifyVpcAttribute"],
                ["$.eventName", "=", "AcceptVpcPeeringConnection"],
                ["$.eventName", "=", "CreateVpcPeeringConnection"],
                ["$.eventName", "=", "DeleteVpcPeeringConnection"],
                ["$.eventName", "=", "RejectVpcPeeringConnection"],
                ["$.eventName", "=", "AttachClassicLinkVpc"],
                ["$.eventName", "=", "DetachClassicLinkVpc"],
                ["$.eventName", "=", "DisableVpcClassicLink"],
                ["$.eventName", "=", "EnableVpcClassicLink"]
            ]
        },
        ## Prowler cloudwatch_log_metric_filter_aws_organizations_changes (CIS 4.15).
        ## The 18 event names of the CIS 4.15 pattern. Prowler also requires
        ## CancelHandshake, CreateOrganization and EnableAllFeatures, which the
        ## CIS pattern lacks, so the exact CIS filter would fail; not required here.
        {'trailWOMAOrg15': [
                ["$.eventSource", "=", r"organizations\.amazonaws\.com"],
                ["$.eventName", "=", "AcceptHandshake"],
                ["$.eventName", "=", "AttachPolicy"],
                ["$.eventName", "=", "CreateAccount"],
                ["$.eventName", "=", "CreateOrganizationalUnit"],
                ["$.eventName", "=", "CreatePolicy"],
                ["$.eventName", "=", "DeclineHandshake"],
                ["$.eventName", "=", "DeleteOrganization"],
                ["$.eventName", "=", "DeleteOrganizationalUnit"],
                ["$.eventName", "=", "DeletePolicy"],
                ["$.eventName", "=", "EnablePolicyType"],
                ["$.eventName", "=", "InviteAccountToOrganization"],
                ["$.eventName", "=", "LeaveOrganization"],
                ["$.eventName", "=", "DetachPolicy"],
                ["$.eventName", "=", "DisablePolicyType"],
                ["$.eventName", "=", "MoveAccount"],
                ["$.eventName", "=", "RemoveAccountFromOrganization"],
                ["$.eventName", "=", "UpdateOrganizationalUnit"],
                ["$.eventName", "=", "UpdatePolicy"]
            ]
        }
    ]
    
    CISMetricsMapRegex = {}
    
    def __init__(self, log, logname, logClient, alarmedMetrics):
        """alarmedMetrics: set of (namespace, metricName) that at least one
        CloudWatch metric alarm in this region watches (Cloudwatch.advise
        builds it from the describe_alarms it already makes)."""
        super().__init__()
        self.init()
        
        self.logClient = logClient
        self.log = log
        self.logname = logname
        self.alarmedMetrics = alarmedMetrics

        self._resourceName = logname
        
        self.metricsInfo = []
        ## Per instance: the class-level list was shared, so one log group's
        ## filters counted for every later log group.
        self.logMetricFilters = []
        
        self.CISMetricsMapRegex = Config.get('Logs::CISMetricsMapRegex', {})
        if len(self.CISMetricsMapRegex) == 0:
            for lists in self.CISMetricsMap:
                for check, rules in lists.items():
                    self.CISMetricsMapRegex[check] = self.regexBuilder(rules)
            
            Config.set('Logs::CISMetricsMapRegex', self.CISMetricsMapRegex)
    
        return
    
    def regexBuilder(self, rules):
        regexPatterns = []
        for rule in rules:
            ## rule[0] / rule[1] are literal text; rule[2] is a regex fragment.
            ## (The old r"\\" + "$..." prefix was a literal backslash followed by
            ## an end-of-string anchor, so no filter pattern ever matched.)
            ## The lookahead stops a longer name satisfying a shorter one
            ## (CreateNetworkAclEntry for CreateNetworkAcl, CreateVpcPeeringConnection
            ## for CreateVpc), as Prowler's \b does.
            regexPattern = re.escape(rule[0]) + r"\s*" + re.escape(rule[1]) + r"\s*[\'\"]*" + rule[2] + r"[\'\"]*(?![\w])"
            regexPatterns.append(regexPattern)
        
        return regexPatterns
    
    # Loop available cloudwatch log metrics in logGroup
    def getAllMetrics(self, nextToken=None):
        args = {"logGroupName": self.log[2]}
        if nextToken:
            args['nextToken'] = nextToken

        resp = self.logClient.describe_metric_filters(**args)
        metricFilters = resp.get('metricFilters')
        for filters in metricFilters:
            self.logMetricFilters.append(filters)
        
        if resp.get('nextToken'):
            self.getAllMetrics(resp.get('nextToken'))
    
    def regexFindCISPatterns(self):
        """A CIS rule passes when one metric filter matches all of its
        clauses AND a CloudWatch alarm watches that filter's metric, as
        Prowler does (metric filter -> metricTransformations
        namespace/metricName -> an alarm on that metric)."""
        for check, rules in self.CISMetricsMapRegex.items():
            matched = [f for f in self.logMetricFilters
                       if all(re.search(rule, f.get('filterPattern') or '') for rule in rules)]
            if not matched:
                self.results[check] = [-1, None]
                continue
            metrics = [(t.get('metricNamespace'), t.get('metricName'))
                       for f in matched for t in (f.get('metricTransformations') or [])]
            if not any(m in self.alarmedMetrics for m in metrics):
                self.results[check] = [-1, 'Metric filter {} found, but no CloudWatch alarm watches its metric {}'.format(
                    ', '.join(f.get('filterName', '?') for f in matched),
                    ', '.join('{}/{}'.format(ns, n) for ns, n in metrics) or '(none)')]

        return
    
    ###### TO DO #####
    ## Change the method name to meaningful name
    ## Check methods name must follow _check[Description]
    def _checkHasLogMetrics(self):
        if self.log[1] == None:
            self.results['trailWithoutCWLogs'] = [-1, None]
            return
        
        args = {"logGroupNamePrefix": self.log[2]}
        
        resp = self.logClient.describe_log_groups(**args)
        logGroups = resp.get('logGroups', [])
        
        # Check if log group exists
        if not logGroups or len(logGroups) == 0:
            self.results['trailWithoutCWLogs'] = [-1, None]
            return
        
        logDetail = logGroups[0]
        
        if logDetail.get('metricFilterCount', 0) == 0:
            self.results['trailWithCWLogsWithoutMetrics'] = [-1, None]
            return
        
        self.getAllMetrics()
        self.regexFindCISPatterns()
        self.findKeyPolicyFilter()

        return

    ## KMS key policy changes (PutKeyPolicy) are not in the CIS 4.7 filter
    ## (trailWOMACMK7), and Security Hub CloudWatch.7 fails when terms are added
    ## to it, so this needs a second filter. A filter covers PutKeyPolicy when it
    ## names it (or a wildcard that matches it) with "=", or selects every KMS
    ## event ($.eventSource = kms.amazonaws.com with no $.eventName clause).
    _EVENT_NAME_EQ = re.compile(r"(?<![!\w])\$\.eventName\s*=\s*[\'\"]*([\w*]+)")
    _KMS_SOURCE_EQ = re.compile(r"(?<![!\w])\$\.eventSource\s*=\s*[\'\"]*kms\.amazonaws\.com[\'\"]*(?![\w])")

    @classmethod
    def coversKeyPolicy(cls, pattern):
        pattern = pattern or ''
        names = cls._EVENT_NAME_EQ.findall(pattern)
        if any(fnmatch.fnmatchcase('PutKeyPolicy', n) for n in names):
            return True
        return bool(cls._KMS_SOURCE_EQ.search(pattern)) and '$.eventName' not in pattern

    def findKeyPolicyFilter(self):
        key = 'trailWOMAKeyPolicy'
        matched = [f for f in self.logMetricFilters if self.coversKeyPolicy(f.get('filterPattern'))]
        if not matched:
            self.results[key] = [-1, None]
            return
        metrics = [(t.get('metricNamespace'), t.get('metricName'))
                   for f in matched for t in (f.get('metricTransformations') or [])]
        if not any(m in self.alarmedMetrics for m in metrics):
            self.results[key] = [-1, 'Metric filter {} catches PutKeyPolicy, but no CloudWatch alarm watches its metric {}'.format(
                ', '.join(f.get('filterName', '?') for f in matched),
                ', '.join('{}/{}'.format(ns, n) for ns, n in metrics) or '(none)')]