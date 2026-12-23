import argparse
import json
import os
import sys

class ArguParser:
    OPTLISTS = {
        "r": "regions",
        "s": "services",
        "l": "log",
        "d": "debug",
        "t": "test",
        "p": "profile",
        "b": "bucket",
        "f": "filters",
        "u": "suppress_file"
    }
    
    CLI_ARGUMENT_RULES = {
        "regions": {
            "required": False, 
            # "errmsg": "Please key in --region, example: --region ap-southeast-1",
            "default": None,
            "help": "--regions ap-southeast-1,ap-southeast-2"
        },
        "services": {
            "required": False,
            "emptymsg": "Missing --services, using default value: $defaultValue",
            "default": "rds,ec2,iam,s3,efs,lambda,guardduty,cloudfront,cloudtrail,elasticache,eks,dynamodb,opensearch,kms,cloudwatch,redshift,apigateway,sqs,glue,sagemaker,bedrock,stepfunctions,sns,wafv2,cognito,acm,kinesis,firehose,ecr,backup,ecs,route53,secretsmanager,eventbridge,config,ssm,codebuild,accessanalyzer,securityhub,inspector,athena,appsync,emr,cloudformation,networkfirewall,codepipeline,codeartifact,codecommit,codedeploy,transfer,dms,vpclattice,fsx,resiliencehub,drs,arc,fis,verifiedpermissions",
            "help": "--services ec2,iam"
        },
        "debug": {
            "required": False,
            "default": False,
            "help": "--debug True|False"
        },
        "log": {
            "required": False,
            "default": None
        },
        ## Removing Feedback
        # "feedback": {
        #     "required": False,
        #    "default": False
        # },
        ## Conflict params
        #"dev": {
        #    "required": False,
        #    "default": False
        #},
        "ztestmode": {
            "required": False,
            "default": False
        },
        "profile": {
            "required": False,
            "default": False
        },
        "tags": {
            "required": False,
            "default": False
        },
        "frameworks": {
            "required": False,
            "default": 'MSR,FTR,SSB,WAFS,CIS,NIST,RMiT,SPIP,RBI',
            "help": "Frameworks to map findings to, comma list, case-sensitive: AAIL,CIS,FTR,IRDAI,MSR,NIST,PBMY,RBI,RMiT,SOC2,SPIP,SSB,WAFS,WAFS2027 (default: MSR,FTR,SSB,WAFS,CIS,NIST,RMiT,SPIP,RBI)"
        },
        "others":{
            "required": False,
            "default": None,
            "help": "reserved for future development"
        },
        'crossAccounts':{
            "required": False,
            "default": False,
            "help": "Screener to run multiple accounts"
        },
        'workerCounts':{
            "required": False,
            "default": 4,
            "help": "Number of parallel threads, recommend 4 for Cloudshell"
        },
        'beta': {
            "required": False,
            "default": None,
            "help": "Deprecated, ignored: the Cloudscape UI is now the default. Will be removed in a future release."
        },
        'suppress_file': {
            "required": False,
            "default": None,
            "help": "Path to JSON file containing suppressions"
        },
        'sequential': {
            "required": False,
            "default": False,
            "help": "Run checks sequentially instead of concurrent (default: concurrent for better performance)"
        },
        'disable-custom-pages': {
            "required": False,
            "default": False,
            "help": "Disable custom pages processing (COH, TA, Findings, Modernize) for faster scans. Only core service analysis will be performed."
        },
        'disable-content-enrichment': {
            "required": False,
            "default": False,
            "help": "Skip fetching AWS blog feeds for the Cloudscape UI's content tab (use for offline or no-egress scans): --disable-content-enrichment 1"
        },
        'resume': {
            "required": False,
            "default": None,
            "help": "Resume a previously interrupted scan (1) or force a fresh scan (0). If omitted and a matching incomplete scan is found in __fork/checkpoint, you'll be prompted."
        },
        'skip-role-check': {
            "required": False,
            "default": False,
            "help": "Skip the scan-start check of the scanning identity's permissions (over-permissive or missing): --skip-role-check 1"
        },
        'skip-cost-explorer': {
            "required": False,
            "default": False,
            "help": "Skip every Cost Explorer read (USD 0.01 per request; about 9 per account). Drops the EC2/RDS cost charts, the EC2 RI and Savings Plans checks, costAllocationTagsNotActivated and COH rightsizing: --skip-cost-explorer 1"
        },
        'scan-groups': {
            "required": False,
            "default": None,
            "help": "Scan named groups of services, e.g. --scan-groups core,data. 'foundation' is always added. Combines with --services. Use --scan-groups list to show the groups."
        }
    }

    BETA_DEPRECATION = "WARNING: --beta is no longer needed; Cloudscape is now the default. The flag is ignored."

    SCAN_GROUPS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'scan_groups.json')
    ALWAYS_GROUP = 'foundation'

    @staticmethod
    def loadScanGroups():
        with open(ArguParser.SCAN_GROUPS_FILE, encoding='utf-8') as f:
            return json.load(f)

    @staticmethod
    def formatScanGroups(groups):
        lines = ["Scan groups ('{}' is always included):".format(ArguParser.ALWAYS_GROUP)]
        for name, members in groups.items():
            lines.append("  {:<11} {}".format(name, ','.join(members)))
        return "\n".join(lines)

    @staticmethod
    def resolveScanGroups(scanGroups, services, groups):
        """Return (groupNames, serviceList) for --scan-groups plus --services.

        groupNames always starts with the always-on group. serviceList is the
        de-duplicated union, in --services default order, then any extra
        explicitly passed services in their given order. Raises ValueError on an
        unknown group name.
        """
        requested = [g.strip().lower() for g in scanGroups.split(',') if g.strip()]
        if not requested:
            raise ValueError("--scan-groups needs at least one group. Valid groups: {}".format(
                ','.join(groups)))
        unknown = [g for g in requested if g not in groups]
        if unknown:
            raise ValueError("Unknown scan group(s): {}. Valid groups: {}".format(
                ','.join(unknown), ','.join(groups)))

        groupNames = [ArguParser.ALWAYS_GROUP]
        for g in requested:
            if g not in groupNames:
                groupNames.append(g)

        wanted = set()
        for g in groupNames:
            wanted.update(groups[g])
        explicit = [s.strip().lower() for s in (services or []) if s.strip()]
        wanted.update(explicit)

        order = ArguParser.CLI_ARGUMENT_RULES['services']['default'].split(',')
        serviceList = [s for s in order if s in wanted]
        for s in explicit:
            if s not in serviceList:
                serviceList.append(s)
        return groupNames, serviceList

    @staticmethod
    def Load():
        parser = argparse.ArgumentParser(prog='Screener', description='Service-Screener, open-source to check your AWS environment against AWS Well-Architected Pillars')
    
        for k, v in ArguParser.CLI_ARGUMENT_RULES.items():
            # Get the short option from OPTLISTS if available, otherwise no short option
            short_opt = None
            for short, long in ArguParser.OPTLISTS.items():
                if long == k:
                    short_opt = short
                    break
            
            # --services parses with no default so we can tell whether it was
            # passed (needed to union it with --scan-groups); filled in below.
            default = None if k == 'services' else v['default']
            if k == 'beta':
                # Deprecated no-op: also accept a bare --beta.
                parser.add_argument('--beta', nargs='?', const='1', default=None, help=v['help'])
            elif short_opt:
                parser.add_argument('-' + short_opt, '--' + k, required=v['required'], default=default, help=v.get('help', None))
            else:
                parser.add_argument('--' + k, required=v['required'], default=default, help=v.get('help', None))
        
        parser.allow_abbrev = False
        args = vars(parser.parse_args())

        servicesPassed = args['services'] is not None
        if not servicesPassed:
            args['services'] = ArguParser.CLI_ARGUMENT_RULES['services']['default']

        # `is not None`: an empty --scan-groups "" must fail, not fall back to a full scan.
        if args.get('scan_groups') is not None:
            groups = ArguParser.loadScanGroups()
            if 'list' in [g.strip().lower() for g in args['scan_groups'].split(',')]:
                print(ArguParser.formatScanGroups(groups))
                sys.exit(0)

            explicit = []
            if servicesPassed:
                if args['services'].strip().upper() == 'ALL':
                    explicit = ArguParser.CLI_ARGUMENT_RULES['services']['default'].split(',')
                else:
                    explicit = args['services'].split(',')
            try:
                groupNames, serviceList = ArguParser.resolveScanGroups(args['scan_groups'], explicit, groups)
            except ValueError as e:
                parser.error(str(e))  # prints usage + message, exits 2

            args['scan_groups'] = ','.join(groupNames)
            args['services'] = ','.join(serviceList)
            print("--scan-groups {} -> scanning {} services: {}".format(
                args['scan_groups'], len(serviceList), args['services']))

        # --beta is accepted (any value) for one release, then removed.
        if args.pop('beta', None) is not None:
            print(ArguParser.BETA_DEPRECATION, file=sys.stderr)

        return args
        
if __name__ == "__main__":
    parser = argparse.ArgumentParser(prog='Screener', description='Service-Screener, open-source to check your AWS environment against AWS Well-Architected Pillars')
    
    for k, v in ArguParser.CLI_ARGUMENT_RULES.items():
        parser.add_argument('-' + k[:1], '--' + k, required=v['required'], default=v['default'], help=v.get('help', None))
    
    args = parser.parse_args()
    print(args.region)
