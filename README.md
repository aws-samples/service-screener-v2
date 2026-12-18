# Service Screener

An open source guidance tool for the AWS environment. Click [here](https://d3si63niga8mq9.cloudfront.net/961319563195/index.html) for sample report.

***Important note***: *The generated report has to be hosted locally and MUST NOT be internet accessible*

Using a coding agent? It reads [AGENTS.md](AGENTS.md) to run the tool and [docs/dev-agents.md](docs/dev-agents.md) to change the code.

This version of Service Screener may not compatible with the Greater China region. Our community folks have made it work [here](https://github.com/lijh-aws-tools/service-screener-cn). 

## Report UI: AWS Cloudscape Design System
The report opens in a modern React UI built on the AWS Cloudscape Design System:
- Self-contained single HTML file (~2.7MB with embedded React and data)
- Enhanced GuardDuty reporting with interactive charts
- Cross-service findings aggregation with advanced filtering
- Interactive modernization recommendations (Sankey diagrams)
- Trusted Advisor integration with pillar-based organization
- Framework compliance reporting with visualizations
- AWS best practices and security insights for the services found in the scan
- Built on AWS Cloudscape Design System (designed for accessibility)
- Mobile responsive design

The Cloudscape UI is built once during setup (see [Installing service-screener V2](#installing-service-screener-v2)). The previous AdminLTE report is still written next to it as `index-legacy.html`. If the Cloudscape UI is not built, the scan writes the AdminLTE report as `index.html` and prints the build command.

`--beta` is no longer needed. It is ignored, prints a warning, and will be removed in a future release.

The scan does not rebuild the Cloudscape UI. After you update the code (`git pull`), rebuild it; the scan prints a warning when the build is older than the UI source.

The best practices and security insights come from AWS blog RSS feeds, fetched during the scan. To skip that (offline or no-egress environments), add `--disable-content-enrichment 1`.

### Standard Features (Always Enabled):
- **⚡ Concurrent Mode**: Parallel check execution for better performance (use `--sequential` to disable)
- **📊 Enhanced TA Data**: Advanced Trusted Advisor data generation
- **🔍 Comprehensive Scanning**: All AWS services with Well-Architected best practices (1,384 checks across 58 services, including 125 checks that cover Prowler security checks missing before)

## Overview
Service Screener is a tool that runs automated checks on AWS environments and provides recommendations based on AWS and community best practices. 

AWS customers can use this tool on their own environments and use the recommendations to improve the Security, Reliability, Operational Excellence, Performance Efficiency and Cost Optimisation at the service level. 

This tool aims to complement the [AWS Well Architected Tool](https://aws.amazon.com/well-architected-tool/). 

## How does it work?
Service Screener uses [AWS CloudShell](https://aws.amazon.com/cloudshell/), a free service that provides a browser-based shell to run scripts using the AWS CLI. It runs multiple `describe` and `get` API calls to determine the configuration of your environment.

## How much does it cost?
Running this tool is free as it is covered under the AWS Free Tier. If you have exceeded the free tier limits, each run will cost less than $0.01.

## Prerequisites
1. Please review the [DISCLAIMER](./docs/DISCLAIMER.md) before proceeding. 
2. You must have an existing AWS Account.
3. You must have an IAM User (or role) with these permissions. They let Service Screener read your settings, not your data (no S3 objects, DynamoDB items, secret values or your parameter values):
   - The AWS managed policies [SecurityAudit](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html) and [ViewOnlyAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ViewOnlyAccess.html)
   - One small policy with the read-only calls those two miss: [docs/iam/ServiceScreenerExtraRead.json](docs/iam/ServiceScreenerExtraRead.json). Create it as a customer managed policy (IAM console > Policies > Create policy > JSON, paste the file) and attach it.
   - AWSCloudShellFullAccess
   - cloudformation:CreateStack
   - cloudformation:DeleteStack

   A test keeps the policy in step with the code: `python3 scripts/iam_policy_sync.py` lists every AWS call the scanner makes and what allows it.

   The extra policy allows `ssm:GetParameter` and `ssm:GetParametersByPath` only on AWS public parameters (`arn:aws:ssm:*::parameter/aws/service/*`), for the ECS agent version, EKS AMI release and Compute Optimizer region checks. It cannot read your own parameters; the ECS secret reference check uses parameter metadata (`ssm:DescribeParameters`) instead.

   A few checks need a read that can return data, so this setup leaves it out. Those checks then say `Unable to evaluate` or are skipped, and the rest of the scan runs as normal: `logs:StartQuery` and `logs:GetQueryResults` (Lambda memory size; they read the Lambda `REPORT` log lines) and `glue:GetConnections` (Glue connection checks; it can return connection passwords). To run those checks, also attach the optional [docs/iam/ServiceScreenerOptionalDataRead.json](docs/iam/ServiceScreenerOptionalDataRead.json). No template attaches it by default.

   The old setup, the AWS managed `ReadOnlyAccess` policy, still works and also covers those checks, but it can read data in many services.

   - (Optional) To write the WAFS results into the AWS Well-Architected Tool (`--others '{"WA": ...}'`), also attach [docs/iam/ServiceScreenerWAToolSync.json](docs/iam/ServiceScreenerWAToolSync.json).

   The CloudTrail threat-detection checks read a capped sample of `cloudtrail:LookupEvents` (event name and identity only), bounded to 60 seconds per scan in total.

4. (Optional) If you need to run cross-account operations, additional permissions are required:
   - iam:SetSecurityTokenServicePreferences

### Why CloudFormation Permissions Are Required

Service Screener creates a temporary, empty CloudFormation stack during each run for audit and compliance purposes. This stack:

- **Contains no actual resources** - It's an empty "marker" stack that incurs no cost
- **Provides audit trail** - Creates a record in CloudFormation history of when Service Screener was executed
- **Enables compliance tracking** - Allows organizations to track security assessment activities
- **Supports partner integrations** - Enables tracking for AWS Partner evaluations (MPE)

The stack is automatically created at the start of each run with a unique name (format: `ssv2-xxxxxxxxxxxx`) and is automatically deleted when the assessment completes. The stack remains visible in CloudFormation history (when viewing "Deleted" stacks) for audit purposes. This approach leverages AWS's built-in audit capabilities without requiring additional logging infrastructure.

## Installing service-screener V2
1. [Log in to your AWS account](https://docs.aws.amazon.com/cloudshell/latest/userguide/getting-started.html#start-session) using the IAM User with sufficient permissions described above. 
2. Launch [AWS CloudShell](https://docs.aws.amazon.com/cloudshell/latest/userguide/getting-started.html#launch-region-shell) in any region. 
3. In the AWS CloudShell terminal, run this script to update python version to 3.13:
  ``` bash
   sudo yum install python3.13 -y
   ```
4. In the same CloudShell terminal, run this script to install the dependencies:
   ``` bash
   cd /tmp
   python3.13 -m venv .
   source bin/activate
   python3.13 -m pip install --upgrade pip
   rm -rf service-screener-v2
   git clone https://github.com/aws-samples/service-screener-v2.git
   cd service-screener-v2
   pip install -r requirements.txt
   python3.13 scripts/unzip_botocore_lambda_runtime.py
   
   # Build the Cloudscape UI (the report UI; needs Node.js 22.22 or later)
   cd cloudscape-ui
   npm install
   npm run build
   cd ..
   
   alias screener='python3 $(pwd)/main.py'
   ```

   **Note:** The Cloudscape UI build takes approximately 30-60 seconds. AWS CloudShell comes with Node.js pre-installed, but AWS does not publish which version, and the build needs Node.js 22.22 or later. Check it with `node --version`. If it is older, `npm install` stops with an error that says so. Install a newer Node.js with [nvm](https://github.com/nvm-sh/nvm) (it goes in your home folder, so it stays across CloudShell sessions), then run the build step again:
   ``` bash
   curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.41.0/install.sh | bash
   source ~/.nvm/nvm.sh
   cd /tmp/service-screener-v2/cloudscape-ui
   nvm install        # reads .nvmrc
   npm install
   npm run build
   cd ..
   ```
   In a new CloudShell session, run `source ~/.nvm/nvm.sh` before you build again.

   **Important:** If you skip the Cloudscape UI build step, the scan still works, but `index.html` is the AdminLTE report. To get the Cloudscape UI, complete the build step above. Rebuild it after you update the code.

5. (Recommended for large accounts or long scans) CloudShell vends credentials through a local proxy that can get overwhelmed under sustained load, causing a scan to fail with `CredentialRetrievalError`. Export static credentials once before running Service Screener to avoid depending on that proxy for the rest of the scan:
   ``` bash
   eval "$(aws configure export-credentials --format env)"
   ```
   **Note:** These exported credentials expire with your CloudShell session token (typically 1-3 hours). If a scan runs longer than that, re-run this command and restart the scan.

## Using Service Screener
When running Service Screener, you will need to specify the regions and services you would like it to run on. For the full list of services currently supported, please see "SERVICES_IDENTIFIER_MAPPING" in [Config.py](./utils/Config.py).

We recommend running it in all regions where you have workloads deployed in. Adjust the commands below to suit your needs then copy and paste it into CloudShell to run Service Screener. 

**Example 1: (Recommended) Run in the Singapore region, check all services**
``` bash
screener --regions ap-southeast-1
```

**Example 2: Run in the Singapore region, check only Amazon S3**
``` bash
screener --regions ap-southeast-1 --services s3
```

**Example 3: Run in the Singapore & North Virginia regions, check all services**
``` bash
screener --regions ap-southeast-1,us-east-1
```

**Example 4: Run in the Singapore & North Virginia regions, check RDS and IAM**
``` bash
screener --regions ap-southeast-1,us-east-1 --services rds,iam
```

**Example 5: Run in the Singapore region, filter resources based on tags (e.g: Name=env Values=prod and Name=department Values=hr,coe)**
``` bash
screener --regions ap-southeast-1 --tags env=prod%department=hr,coe
```

**Example 6: Run in all regions and all services**
``` bash
screener --regions ALL
```

**Example 7: Run with suppression file to ignore specific findings**
``` bash
screener --regions us-east-1 --services s3 --suppress_file ./suppressions.json
```

### Scan Groups

Use `--scan-groups` to scan named groups of services instead of everything. The `foundation` group (IAM, CloudTrail, GuardDuty, KMS and other security basics) is always added. Groups combine with `--services`: the scan covers both. The report marks the scan as partial and names the groups scanned.

Groups: `foundation`, `core`, `containers`, `data`, `ai`, `serverless`, `devops`, `resilience`. They are defined in `utils/scan_groups.json`.

``` bash
# Show each group and its services
screener --scan-groups list

# Scan foundation + core + data
screener --regions ap-southeast-1 --scan-groups core,data

# Scan foundation + containers, plus Amazon S3
screener --regions ap-southeast-1 --scan-groups containers --services s3
```

## Performance Options

### Disable Custom Pages
For faster scans focused on core AWS service analysis, you can disable custom pages processing:

``` bash
screener --regions ap-southeast-1 --services ec2,s3,rds --disable-custom-pages 1
```

This skips processing of:
- **Cost Optimization Hub (COH)** - AWS cost optimization recommendations
- **Trusted Advisor (TA)** - TA check results and pillar organization  
- **Findings aggregation** - Cross-service findings analysis
- **Modernize recommendations** - Modernization pathway analysis

**Performance benefits:**
- **Time savings:** ~2-3 minutes per scan
- **Faster execution:** Focuses only on core service security checks
- **Reduced API calls:** Skips COH, TA, and aggregation APIs

**Use cases:**
- CI/CD pipeline integration where speed is critical
- Quick security validation checks
- Development and testing environments
- Core service analysis without additional insights

**Example: Fast security scan**
``` bash
screener --regions us-east-1 --services ec2,iam,s3 --disable-custom-pages 1
```

## Resuming an Interrupted Scan

If a scan crashes partway through (e.g. a CloudShell credential hiccup, a network blip), you don't have to restart from scratch. Service Screener checkpoints completed resources to disk as it goes.

Just re-run the same command. If Service Screener finds an incomplete scan matching the same `--services`/`--regions`/`--tags`/accounts, it will ask:
``` text
Found an incomplete scan matching this request:
  services: sagemaker
  regions:  ap-southeast-1
  accounts: default
  started:  2026-09-23T06:08:40+00:00
Resume from where it left off? [y/n]:
```
- `y` — skips everything already completed, only scans what's left.
- `n` — discards the checkpoint and scans everything again.

You can skip the prompt with an explicit flag:
``` bash
# Force resume; fails loudly if this command's scope doesn't match the checkpoint
screener --regions ap-southeast-1 --services sagemaker --resume 1

# Force a fresh scan, ignoring any checkpoint
screener --regions ap-southeast-1 --services sagemaker --resume 0
```

If a leftover checkpoint exists but doesn't match the current command (different services/regions), Service Screener won't prompt — it just discards it and starts fresh, since resuming would resume the wrong scan.

**Current scope:** the check-skip half of checkpointing (don't re-run rule logic for an already-scanned resource) works for every service automatically. The API-call-skip half (don't re-fetch resource detail either) is wired into 20 services: sagemaker, sns, kms, acm, kinesis, firehose, secretsmanager, eventbridge, emr, eks, stepfunctions, athena, iam, cognito, bedrock, backup, wafv2, ecs, route53, codebuild.

For the remaining services, either their list call already returns full detail in one shot (ec2, rds, and most others — nothing extra to skip, `Evaluator.run()`'s check-skip is the whole win) or wiring the API-call-skip was investigated and deliberately not done, because it would risk silently wrong or missing findings rather than just wasted API calls — dynamodb and opensearch have driver-level calls outside any gateable check method, sqs's per-queue call feeds a cross-queue DLQ computation, and inspector has no per-resource enumeration to gate at all.

## Other parameters

### Suppression File
To suppress specific findings, create a JSON file with the suppressions and use the `--suppress_file` parameter (short form `-u`):

```json
{
 "metadata": {
   "version": "1.0",
   "description": "Your suppression description"
 },
 "suppressions": [
   {
     "service": "s3",
     "rule": "BucketReplication"
   },
   {
     "service": "s3",
     "rule": "BucketVersioning",
     "resource_id": ["Bucket::my-bucket-name"]
   }
 ]
}
```

For more details, see the [suppressions documentation](./docs/Suppressions.md).

### Migration Evaluation ID
For AWS Partners conducting migration evaluations:
```json
{
    "mpe": {
        "id": "aaaa-1111-cccc"
    }
}
```

Usage:

``` bash
screener --regions ap-southeast-1 --others '{"mpe": {"id": "aaaa-1111-cccc"}}'
```

### Well-Architected Tool Integration
To create a workload and milestone in the Well-Architected Tool:
``` json
{
    "WA": {
        "region": "ap-southeast-1",
        "reportName": "SS_Report",
        "newMileStone": 1
    }
}
```

Parameters:

- `region`: The region where the Well-Architected workload will be created
- `reportName`: Name of the workload (use existing name to update)
- `newMileStone`:
   - Set to 1 to create a new milestone each time (Recommended)
   - Set to 0 to create a milestone only if none exists

Usage:

``` bash
screener --regions ap-southeast-1 --others '{"WA": {"region": "ap-southeast-1", "reportName": "SS_Report", "newMileStone": 1}}'
```

### Combining Parameters
You can combine both MPE and WA parameters:

``` json
{
    "WA": {
        "region": "ap-southeast-1",
        "reportName": "SS_Report",
        "newMileStone": 1
    },
    "mpe": {
        "id": "aaaa-1111-cccc"
    }
}
```

Usage:

``` bash
screener --regions ap-southeast-1 --others '{"WA": {"region": "ap-southeast-1", "reportName": "SS_Report", "newMileStone": 1}, "mpe": {"id": "aaaa-1111-cccc"}}'
```

## Downloading the report
The output is generated as a ~/service-screener-v2/output.zip file. 
You can [download the file](https://docs.aws.amazon.com/cloudshell/latest/userguide/working-with-cloudshell.html#files-storage) in the CloudShell console by clicking the *Download file* button under the *Actions* menu on the top right of the CloudShell console. 

Once downloaded, unzip the file and open 'index.html' in your browser. The AdminLTE report is in 'index-legacy.html' in the same folder. You should see a page like [this](https://dev.d11el1twchxpia.amplifyapp.com/961319563195/index.html).

The Cloudscape UI includes:
- **GuardDuty Special Handling** - Dedicated charts, settings, and grouped findings
- **Cross-Service Findings** - Aggregated findings across all services with advanced filtering
- **Modernization Recommendations** - Interactive Sankey diagrams showing modernization pathways
- **Trusted Advisor Integration** - TA check results with pillar-based organization

Ensure that you can see the service(s) run on listed on the left pane.
You can navigate to the service(s) listed to see detailed findings on each service. 


## Using the report 
The report provides you an easy-to-navigate dashboard of the various best-practice checks that were run. 

Use the left navigation bar to explore the checks for each service. Expand each check to read the description, find out which resources were highlighted, and get recommendations on how to remediate the findings.  

Besides the HTML report, you can also find two JSON files that record the findings in each AWS account's folder:

- `api-raw.json`: Contains the raw findings
- `api-full.json`: Contains the full results in JSON format

### Modernize page
The Cloudscape report's Modernize page (`#/page/modernize`) reuses the findings of the scan; it makes no extra AWS calls. It groups resources flagged by existing checks into tracks: Graviton (Arm), newer generation, end of life / support, older patterns and database moves. Each track shows a Sankey diagram (track → pathway → suggested target) and a table with the service, the number of flagged resources, the suggested target and why. Each pathway links to its check on the Findings page. Suppressed findings are not counted, and pathways with no resources are hidden. The mapping lives in `utils/CustomPage/Pages/Modernize/pathways.json`.

The self-managed to managed track lists EC2 instances that likely run an engine themselves. Databases, caches and search engines come from the existing `selfManagedDataStoreOnEc2` check (a server package in SSM Inventory, or a security group that opens the default port), split by the engine its finding names: MySQL / MariaDB / PostgreSQL / SQL Server / Oracle (RDS or Aurora), Redis / Valkey / Memcached (ElastiCache), Elasticsearch / OpenSearch (OpenSearch Service), MongoDB (DocumentDB) and Cassandra (Keyspaces). Message brokers come from `EC2LikelySelfManagedMessaging`: Kafka (MSK) and RabbitMQ (Amazon MQ). Both checks read SSM Inventory (`AWS:Application`) first, once per instance. A server package there marks the row Confirmed. When inventory shows no broker package, an open broker port is not flagged. Without inventory (instance not SSM-managed, inventory not collected, or the call failed) the broker check falls back to a security group that accepts Kafka 9092 or RabbitMQ 5672, using the same 10-port range cut-off, and the data store check to the default port. Those rows are marked Likely: confirm on the instance. A pathway with both kinds shows how many of each. So each instance gets one finding per check, never two for the same port. When the scan has Cost Optimization Hub data, each pathway and track also shows the estimated monthly savings of the COH recommendations for its flagged resources (each recommendation counted once in the track and page totals). A pathway row shows the savings of any COH recommendation on its resources, not only of that move, so one recommendation can show on several rows. Without COH data no savings are shown.

## Contributing to service-screener
We encourage public contributions! Please review [CONTRIBUTING](./CONTRIBUTING.md) for details on our code of conduct and development process.
Before you open a pull request, run `scripts/local-gate.sh` to run the tests CI runs (see [docs/dev-agents.md](./docs/dev-agents.md#local-gate-all-pr-checks-in-one-run)).

## Development Guide
A comprehensive development guide is available at [Development Guide](./docs/DevelopmentGuide.md).

## Contact
Please review [CONTRIBUTING](./CONTRIBUTING.md) to raise any issues. 

## Security
See [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for more information.

## License
This project is licensed under the Apache-2.0 License.

