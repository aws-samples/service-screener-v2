# Service Screener

**A free, read-only health check for your AWS account: 1,390 best-practice checks across 58 services, run from AWS CloudShell in minutes.**

Service Screener scans your AWS account and tells you what to fix first. It calls read-only `describe`, `get` and `list` APIs and writes one offline HTML report. Findings are sorted by the 5 Well-Architected pillars: Security, Reliability, Operational Excellence, Performance Efficiency and Cost Optimization. They are also mapped to 14 frameworks: CIS AWS Foundations, NIST SP 800-53, SOC 2, AWS FTR, AWS Startup Security Baseline (SSB), Well-Architected Security Pillar (WAFS, WAFS2027 preview), Agentic AI Lens (AAIL), AWS SPIP, MSR, BNM RMiT, RBI, IRDAI and PBMY. Some are opt-in with `--frameworks`: WAFS2027, SOC 2, AAIL, IRDAI and PBMY (steps to defend against AI-driven attacks, for customers in Malaysia). The report stays on your computer. [Sample report](docs/sample-report/README.md) · [Trust and safety](#trust-and-safety) · [IAM](docs/iam/README.md)

| Who it's for | What they get |
|---|---|
| AWS Solutions Architects and Partners | Pre-work for a Well-Architected Review, FTR or migration evaluation (MPE), with an optional [WA Tool export](#well-architected-tool-integration) |
| Customer cloud and platform teams | A fix list per service and pillar; run it on a timer with the [scheduler](usecases/scheduler/README.md), or ask an AI assistant about it through the [MCP server](usecases/mcp/README.md) |
| Security, risk and audit teams | Findings mapped to CIS, NIST, SOC 2 and regional rules (RMiT, RBI, IRDAI), plus a CloudTrail record of who ran each scan and when |

**Start in 3 commands.** In [AWS CloudShell](https://docs.aws.amazon.com/cloudshell/latest/userguide/getting-started.html#launch-region-shell), signed in with the [permissions below](#prerequisites):
<!-- Same commands as "Installing service-screener V2" below; change both together. -->
``` bash
git clone https://github.com/aws-samples/service-screener-v2.git ~/service-screener-v2
bash ~/service-screener-v2/scripts/install.sh
screener --regions ap-southeast-1
```
Then download `output.zip` and open `index.html` ([Downloading the report](#downloading-the-report)). Options: [Using Service Screener](#using-service-screener).

![Service Screener report overview, from a scan of the AWS Emulator](docs/images/sample-overview.png)

More: an [MCP server](usecases/mcp/README.md) for AI assistants, a [scheduler](usecases/scheduler/README.md) for repeat scans, [cross-account](usecases/crossAccounts/README.md) and [organization](usecases/accountsWithinOrganization/README.md) scans. Report screenshots: [a service page](docs/images/sample-service.png) and [a framework page](docs/images/sample-framework.png).

Using a coding agent? It reads [AGENTS.md](AGENTS.md) to run the tool and [docs/dev-agents.md](docs/dev-agents.md) to change the code.

This version of Service Screener may not compatible with the Greater China region. Our community folks have made it work [here](https://github.com/lijh-aws-tools/service-screener-cn). 

## Trust and safety
- **Read-only checks.** The scan reads your settings through `describe`, `get` and `list` API calls. It does not change, create or delete your resources. The permissions are in [Prerequisites](#prerequisites) and [docs/iam/README.md](docs/iam/README.md).
- **One write: an audit marker stack.** Each run creates one empty CloudFormation stack named `ssv2-<12 hex characters>` (one per account in a cross-account scan), in the first region you scan (`us-east-1` for `--regions ALL`). It holds no resources and costs nothing. It is an audit trail of every Service Screener run in the account. Many runs are done by AWS Partners assessing a customer's account, so the customer can see who ran it and when: the CloudTrail `CreateStack` event and the `ssv2-` stack show it. The scan leaves the stack in place. This is the only write the scan makes, and it is required: without `cloudformation:CreateStack` the scan stops. You may delete old `ssv2-` stacks; their CloudTrail events stay. More: [why CloudFormation permissions are required](docs/iam/README.md#why-cloudformation-permissions-are-required).
- **Opt-in write.** [`--others` with `WA`](#well-architected-tool-integration) creates a workload and milestone in the Well-Architected Tool and fills in its answers. It runs only when you pass it.
- **Your data stays local.** Results are written to files in CloudShell (`output.zip`, `api-raw.json`, `api-full.json`). The scan does not upload them. You download the report yourself. (The optional [scheduler](usecases/scheduler/README.md) stores results in an S3 bucket in your own account.)
- **What goes out.** Besides AWS API calls, the scan makes plain HTTPS GET requests to two public sources. No account data is sent to either.
  - Public AWS RSS feeds (`aws.amazon.com/blogs/.../feed/` and the What's New feed) for the report's best-practice and security-insight content. Add `--disable-content-enrichment 1` to skip them, for offline or no-egress scans.
  - The EC2 scan reads `endoflife.date/api/mssqlserver.json` and `endoflife.date/api/windows-server.json` for SQL Server and Windows Server end-of-life dates. If they cannot be reached, it uses built-in dates.
- **Cost.** Some checks (EC2, RDS, IAM) and the Cost Optimization Hub page call Cost Explorer, and Cost Explorer bills USD 0.01 per request. A scan sends about 9 per account, whatever the number of regions. Skip them with `--skip-cost-explorer 1`. See [docs/COST.md](docs/COST.md).
- **Tested before each change.** Pull requests run pytest, Bandit (security lint), the framework and reporter validators, and an end-to-end scan on the local AWS Emulator, with no AWS account. `scripts/local-gate.sh` runs the same checks locally ([how](docs/dev-agents.md#local-gate-all-pr-checks-in-one-run)).
- **Keep the report private.** ***Important note***: *The generated report has to be hosted locally and MUST NOT be internet accessible*
- **Report a security issue** through [SECURITY.md](SECURITY.md), not a public issue.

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
- **🔍 Comprehensive Scanning**: All AWS services with Well-Architected best practices (1,390 checks across 58 services, including 125 checks that cover Prowler security checks missing before)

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
3. Python 3.13 or newer. `scripts/install.sh` installs it on CloudShell and refuses older versions.
4. You must have an IAM User (or role) with these permissions. They read your settings, not your data. Details, optional policies and cross-account needs: [docs/iam/README.md](docs/iam/README.md).
   - AWS managed policies [SecurityAudit](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html) and [ViewOnlyAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ViewOnlyAccess.html)
   - [docs/iam/ServiceScreenerExtraRead.json](docs/iam/ServiceScreenerExtraRead.json), as a customer managed policy
   - AWSCloudShellFullAccess
   - cloudformation:CreateStack and cloudformation:DeleteStack

Each run creates an empty CloudFormation stack as an audit trail and leaves it in place ([why](docs/iam/README.md#why-cloudformation-permissions-are-required)).

## Installing service-screener V2
[Log in to your AWS account](https://docs.aws.amazon.com/cloudshell/latest/userguide/getting-started.html#start-session) with the IAM User above, launch [AWS CloudShell](https://docs.aws.amazon.com/cloudshell/latest/userguide/getting-started.html#launch-region-shell) in any region, and run:
``` bash
git clone https://github.com/aws-samples/service-screener-v2.git ~/service-screener-v2
bash ~/service-screener-v2/scripts/install.sh
screener --regions ap-southeast-1
```
- The script installs Python 3.13 if needed, makes a venv in `~/service-screener-v2/.venv`, gets the Cloudscape UI and adds a `screener` command. It is safe to run again; `bash scripts/install.sh --help` lists its options, such as `install.sh --no-ui` to skip the UI (the scan then writes the AdminLTE report).
- The UI comes prebuilt from the latest GitHub release, checked by its sha256, when it matches your clone. Otherwise the script builds it (30-60 seconds, Node.js 22.22 or later; it installs nvm v0.41.0 and that Node.js if needed). A scan never needs Node.js.
- CloudShell keeps your home folder (1 GB) between sessions, so in a new session just run `screener` again. The install takes about 130 MB. To update: `git -C ~/service-screener-v2 pull`, then run the script again.
- For long scans, run `eval "$(aws configure export-credentials --format env)"` first to avoid `CredentialRetrievalError`.
- Manual steps and troubleshooting: [docs/INSTALL.md](docs/INSTALL.md).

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

With no terminal (a scheduler, the MCP server, CI), it does not ask: it starts a fresh scan, the same as `--resume 0`, and says so. Pass `--resume 1` to resume.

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
The output is generated as `output.zip` in your clone; the scan prints its full path at the end. With the commands above that is /home/cloudshell-user/service-screener-v2/output.zip (in the *Download file* dialog, `service-screener-v2/output.zip` also works). 
You can [download the file](https://docs.aws.amazon.com/cloudshell/latest/userguide/working-with-cloudshell.html#files-storage) in the CloudShell console by clicking the *Download file* button under the *Actions* menu on the top right of the CloudShell console. 

Once downloaded, unzip the file and open 'index.html' in your browser. The AdminLTE report is in 'index-legacy.html' in the same folder. You should see a page like the [sample report](docs/sample-report/README.md).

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
See [SECURITY.md](SECURITY.md) and [CONTRIBUTING](CONTRIBUTING.md#security-issue-notifications) for more information. How the tool treats your account: [Trust and safety](#trust-and-safety).

## License
This project is licensed under the Apache-2.0 License. Third-party licences are listed in [docs/THIRD_PARTY_LICENSES.md](docs/THIRD_PARTY_LICENSES.md).

