# Changelog

All notable changes to Service Screener v2 are listed here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Version numbers follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
How to cut a release: [docs/RELEASING.md](docs/RELEASING.md).

## [Unreleased]

### Added

- `PBMY` framework (opt-in, `--frameworks PBMY`): an AI-driven attack defence playbook view for Malaysia. 69 steps; 58 map to existing checks (including `iamCompromisedKeyQuarantined` and `healthOpenAbuseEvents`), and process or people steps are manual evidence rows. No new checks and no new AWS calls.
- `framework_PBMY.kpi` in `api-full.json`, shown as "Key metrics" on the PBMY page of the Cloudscape report: open high severity findings, failed controls with a high finding, and IAM users with unused access keys, unused roles and unused console passwords, all counted from this report's findings. Open critical exposure findings show "Not evaluated" and point to `shubOpenCriticalExposures`, which holds that count per Region.
- IAM: `iamCompromisedKeyQuarantined` (Security, High) flags each IAM user, role or group with an AWS managed compromised-key quarantine policy attached (`AWSCompromisedKeyQuarantine`, `V2`, `V3`, `V4`). One `iam:ListEntitiesForPolicy` call per policy per scan; a policy that does not exist in the partition is skipped.
- IAM: `healthOpenAbuseEvents` (Security, High) flags open AWS Health abuse and credential-risk events (`AWS_ABUSE_*`, `AWS_RISK_*`) for the account, and for the organization when the AWS Health organizational view is on, with the affected account IDs. Without a Business, Enterprise On-Ramp or Enterprise Support plan it reports not evaluable. Both calls are in `SecurityAudit`, so the IAM policy does not change.
- Security Hub: `shubOpenCriticalExposures` (S, H) counts open (New or In Progress) critical and high exposure findings in the new AWS Security Hub with `GetFindingStatisticsV2`. It reads counts per severity only. Regions without the new Security Hub or its Essentials plan report INFO.
- Security Hub: `shubNotCentrallyConfigured` (S, M) flags a Security Hub CSPM delegated administrator whose organization uses local configuration, or central configuration with no configuration policy applied. Declarative policies (central configuration DISABLED), linked Regions and non-administrator accounts report INFO.
- CloudTrail: `trailBucketObjectLockWeak` (S, M) flags a trail whose S3 bucket in the same account does not lock log files for at least 3 years in COMPLIANCE mode (Object Lock off, no default retention, GOVERNANCE mode, or a shorter retention). It reads `GetObjectLockConfiguration` only. Buckets in another account, and read errors, report INFO.
- CloudWatch: `trailWOMAKeyPolicy` (S, L) flags a CloudTrail log group with no alarmed metric filter that catches AWS KMS `PutKeyPolicy`. A filter that names `PutKeyPolicy` (or a wildcard that matches it) or selects every KMS event counts. It asks for a second filter, so the CIS 4.7 filter (`trailWOMACMK7`, Security Hub CloudWatch.7) stays exact.

### Changed

- Scheduler: the scan image (`usecases/scheduler/docker/Dockerfile`) now uses the `python:3.15-slim` base, from upstream (dependabot).
- EC2: `ec2ImdsDefaultNotRequired` also reads `HttpTokensEnforced` and `ManagedBy` from `GetInstanceMetadataDefaults`. A region whose defaults require IMDSv2 but do not enforce it is now flagged, and the message says whether tokens are not required, not enforced, or both, and who manages the setting. No new IAM action.
- CloudTrail: `cloudtrailThreatPrivilegeEscalation` also counts the persistence events `CreateUser`, `CreateFunctionUrlConfig`, `PutRule`, `PutTargets` and `ModifyInstanceMetadataOptions`. The list grows from 51 to 56 actions, but the trigger stays at 11 distinct listed actions (more than 20% of Prowler's 51), so the added names do not make the detector less sensitive. Lambda event names that carry an API version (`CreateFunction20150331`, `UpdateFunctionCode20150331v2`, `AddPermission20150331v2`) now match their listed action. The description now says these actions are also normal admin and hardening work, so review before acting. Sampling and time budget do not change.
- Internal: the steps of `main()` move out of `main.py` into `utils/RunOptions.py` (flags, Config setup), `utils/AccountTargets.py` (sessions, accounts, STS, role check, audit marker), `utils/ScanRunner.py` (scope, checkpoint, worker pool, totals, custom pages), `utils/RunWorkspace.py` (log, `__fork/`, old outputs, `output.zip`) and `utils/ContentEnrichment/runner.py` (content enrichment). `main.py` keeps `main()`, the account loop and output generation. CLI flags, messages, exit codes and report output do not change.
- Internal: `main()` in `main.py` is split into small named steps (`parseOptions`, `initConfig`, `defaultSession`, `resolveAccounts`, `resolveScope`, `loadAccountInfo`, `createAuditMarker`, `scanAndReport`, `packageOutput` and others), run in the same order as before. CLI flags, messages, exit codes and report output do not change.
- Internal: `run_check.py` (`utils/CheckRunner`) now builds each service with the same per-region step as the full scan, `Screener.prepareServiceRegion`, and the unused `GLOBALRESOURCES_<service>` code in `Screener.scanByService` is gone. Report output does not change.
- Internal: `services/Reporter.py` and the MCP server's fallback cache (`usecases/mcp/mcp_server/cache.py`) read `__fork/` through `utils/ForkResults.py`. The MCP fallback cache no longer lists `api.json` or `CustomPage.*.json` as services, and lists services in sorted order. A `__fork/` that holds only those files now counts as no scan results.

### Fixed

- ElastiCache: `LatestInstance` no longer flags every node. The list of latest families held names such as `r7rg` instead of `r7g`, so nothing matched. `cache.c*` node types are now reported in full (`c7gn.large`, not `7gn.large`).
- `s3` `MacieToEnable` and `guardduty` `detectiveNotEnabled` no longer advise Macie or Detective in a Region that does not offer them (ap-southeast-5 today). botocore's endpoint data decides, with no AWS call. The other Macie checks record "Macie is not offered in this Region" there.
- CloudTrail: `SNSTopicNoLongerValid` is now reported when the SNS topic of a trail no longer exists. The driver compared the error with `NotFoundException`, but SNS sends the code `NotFound`, and the check had no entry in `cloudtrail.reporter.json`.

## 2.7.0 - 2026-12-21

Changes since 2.6.0 (19 December 2026).

### Highlights

- CloudShell: install once into `~/service-screener-v2`; with the prebuilt UI attached to the release, no Node.js is needed. kuettai/service-screener-v2#143
- Cost Explorer: a default scan sends 9 requests per account (USD 0.01 each), shows the cost at the start, and `--skip-cost-explorer 1` sends none. See `docs/COST.md`. kuettai/service-screener-v2#142
- Each rule has exactly one Well-Architected pillar. kuettai/service-screener-v2#139
- Cloudscape report: framework pages built on a structured control list, a service page table with a detail panel, dark mode, and a smaller `api-full.json`. kuettai/service-screener-v2#132 kuettai/service-screener-v2#133 kuettai/service-screener-v2#134 kuettai/service-screener-v2#135 kuettai/service-screener-v2#138
- Fixes for aws-samples#212 (ASG with a deleted target group or launch template) and aws-samples#218 (`innodb_open_files` default), and a one-line message when there are no AWS credentials. kuettai/service-screener-v2#141
- README first screen, a "Trust and safety" section, `SECURITY.md` and a sample report. kuettai/service-screener-v2#140

### Upgrade notes and behaviour changes

Read these before you upgrade.

- **Python 3.13 or newer is required** (2.6.0 ran on 3.10). `scripts/install.sh` and `scripts/local-gate.sh` refuse an older Python. Make a new venv on 3.13 and run `pip install -r requirements.txt` again. kuettai/service-screener-v2#129
- **CloudShell install path:** the README now clones into `~/service-screener-v2`, which CloudShell keeps between sessions (it clears `/tmp`). Clone there and run `bash scripts/install.sh` once; a new session then just runs `screener`. The report zip is still written to `/tmp/service-screener-v2/output.zip`. kuettai/service-screener-v2#143
- **Cost Explorer:** add `--skip-cost-explorer 1` to scans that must not spend on Cost Explorer requests. The report then has no EC2 or RDS cost charts and no rightsizing rows on the COH page, and `CEReservedInstance`, `CESavingsPlans` and `costAllocationTagsNotActivated` say "Not evaluated". kuettai/service-screener-v2#142
- **IAM:** `ssm:GetMaintenanceWindowTask` moves to the optional `docs/iam/ServiceScreenerOptionalDataRead.json`. Update the stack set and redeploy the scheduler to drop it from the default role. kuettai/service-screener-v2#129
- **Scheduler:** its Lambda functions move to `python3.13`. Redeploy the scheduler stack. kuettai/service-screener-v2#129
- **`api-full.json`:** `framework_<NAME>` no longer has the `details` HTML rows; read the new `controls` list. kuettai/service-screener-v2#132 kuettai/service-screener-v2#138
- A repeat scan with no terminal (scheduler, MCP, CI) and a matching checkpoint now starts fresh instead of crashing. Pass `--resume 1` to resume. kuettai/service-screener-v2#129

### Added

- **CloudShell: install once, no Node.js.** The README clones into `~/service-screener-v2`, which CloudShell keeps between sessions (it clears `/tmp`), so a new session just runs `screener`. `scripts/install.sh` downloads the prebuilt Cloudscape UI (`cloudscape-ui-dist.tar.gz`) from the latest GitHub release, checks its sha256, and uses it only when it was built from the same UI source as the clone; otherwise it builds the UI with Node.js as before (`--build-ui` forces that). A re-run skips a UI already built from the current source. In CloudShell it warns about a clone outside `~`, keeps pip and npm caches out of the home folder, removes `node_modules` after a local build, and prints the install size. The maintainer attaches the asset with `scripts/build-ui-asset.sh` (docs/RELEASING.md step 11). `main.py` prints the real `output.zip` path. kuettai/service-screener-v2#143
- **Cost Explorer spend is smaller, shown and can be turned off.** Cost Explorer bills USD 0.01 per request. A default scan now sends 9 per account whatever the number of regions (was 5 per region plus 5; 20 for 3 regions, 90 for 17). EC2 and RDS send their cost-chart queries once per account instead of once per region, a denied query is not retried in every region, and the COH page no longer sends a Savings Plans request whose answer it never read (Cost Optimization Hub, free, lists them). The scan prints the expected count and price at the start of each account, and `--skip-cost-explorer 1` sends none. See `docs/COST.md`. kuettai/service-screener-v2#142
- README first screen: who it is for, the 3-command CloudShell start, a report screenshot, and the pillars, 13 frameworks, MCP server and scheduler by name. A new "Trust and safety" section (read-only checks, the one CloudFormation audit marker stack, what goes out, cost, test gates), `SECURITY.md`, and a Cloudscape sample report from an AWS Emulator scan in `docs/sample-report/` with screenshots in `docs/images/`. The dead Amplify sample link is gone; the old AdminLTE sample is labelled legacy. `--frameworks` now has help text that lists the valid names. `docs/iam/README.md` now says the marker stack stays after the scan (it said it was deleted; the delete call has been off since cross-account support). kuettai/service-screener-v2#140
- `api-full.json`: each `framework_<NAME>` has a new `controls` list with the control id, title (SOC2, WAFS2027, IRDAI; WAFS with WA Tool access), status, mapped `{service, check, status}` and references as `{title, url}`. It replaces the old `details` HTML rows (see Changed). Shape in `docs/dev-agents.md`. kuettai/service-screener-v2#132 kuettai/service-screener-v2#138

### Changed

- Each rule now has exactly one Well-Architected pillar. The 56 rules whose `category` held two or three letters (such as s3 `BucketVersioning` `RS`, elasticache `LatestInstance` `PCS`) keep only their first letter, which was already the pillar the report used. `scripts/validate_reporter.py` rejects a `category` with more than one letter, and `Reporter.py` no longer writes the unused `__categorySub` field. Report pillars and counts do not change. kuettai/service-screener-v2#139
- Cloudscape service pages: the Dashboard Services table sorts on every column; one severity palette across the report; impact tags show an icon and a word; "Unique Rules" (always 0) is now "Failed checks"; the navigation uses AWS service names and shows each service's failed-check count; empty pages say why. kuettai/service-screener-v2#133
- Cloudscape service page: failed checks in a table with filter, sort, pages, saved preferences and CSV export; selecting a check opens a detail panel with its resources per region. Dark mode follows the system setting, with a toggle in the top navigation. kuettai/service-screener-v2#134
- Cloudscape framework pages: the control table comes first and the charts sit in one collapsed section. The Control column shows `CloudTrail.1` (with its title when the map has one); failed checks link to their findings, and every check shows its status (Not run, Passed, ...). References are a short list of links with their site, each once, with "Show more". "Not Available" is now "Not assessed", with help. The Framework overview drops the summed "Overall Compliance" figure, sorts, and colours each rate by threshold. Reports without `controls` still render. kuettai/service-screener-v2#135
- `api-full.json`: `framework_<NAME>` no longer has the `details` HTML rows; `controls` holds the same controls. On a 47-service emulator scan the file drops from 3.7 MB to 2.6 MB with the default 9 frameworks, and from 5.1 MB to 3.1 MB with all 13. The AdminLTE framework pages still show the HTML, and the Cloudscape UI still reads `details` in older reports. kuettai/service-screener-v2#138
- Cloudscape framework pages: columns can be resized, and References is wider: at least 200 px, it takes the space left over (220 px at a 1280 px window, 299 px at 1440; was about 120-175 and 185-215). Above 1280 px, Mapped checks gets half of the extra room; the widths follow a window resize. kuettai/service-screener-v2#138
- Cloudscape UI: the Reliability and Ops Excellence pillar tags are darker (`#c7108f`, `#b3500a`), so white text on them is 5.4:1 and 5.2:1 (was 3.8:1 and 2.4:1) in light and dark mode. kuettai/service-screener-v2#138
- Cloudscape UI: breadcrumbs on service and framework pages; framework names keep their case (RMiT). The side navigation opens again when the window grows back to desktop width, the top navigation stays in view, and a new page starts at the top (the GuardDuty page could show without either navigation). kuettai/service-screener-v2#135
- **Python 3.13 or newer is now required** (was 3.10). `setup.py` sets `python_requires='>=3.13'`; `scripts/install.sh` and `scripts/local-gate.sh` refuse an older Python and say which version they found. CI still tests 3.13, 3.14 and 3.15. kuettai/service-screener-v2#129
- Dependencies held back for Python 3.10 are bumped: `python-dateutil` 2.9.0.post0 -> 4.0.0, `hypothesis` 6.168.5 -> 6.177.1. kuettai/service-screener-v2#129
- `licenses.txt` moves to `docs/THIRD_PARTY_LICENSES.md` and is current again (it said 2.1.0 and missed feedparser, bleach and others). It lists each direct Python and Cloudscape UI dependency with its version, licence and link, and the libraries vendored in `adminlte/aws/res/` (AdminLTE, Bootstrap, jQuery, Chart.js, DataTables, Font Awesome Free, Select2 and others); `scripts/third_party_licenses.py` rebuilds it, and a test fails when a dependency is missing from it. kuettai/service-screener-v2#136
- The scheduler result-processor Lambda (`openpyxl==3.1.5`) and the COH test requirements now use exact pins. kuettai/service-screener-v2#129
- The scheduler's four Lambda functions (config updater, result processor, image build start and check) run on `python3.13` (was `python3.12`), the same minimum as the scanner. Redeploy the scheduler stack to move them. kuettai/service-screener-v2#129
- **IAM:** `ssm:GetMaintenanceWindowTask` moves from `docs/iam/ServiceScreenerExtraRead.json` (and the cross-account template) to the optional `docs/iam/ServiceScreenerOptionalDataRead.json`, because it can return task parameter values. Without it, `ssmNoAutomatedPatching` says `Unable to evaluate` for a maintenance window task registered with invocation parameters; the scan-role check does not list it as missing. Update the stack set and redeploy the scheduler to drop it. kuettai/service-screener-v2#129

### Fixed

- EC2 Auto Scaling (aws-samples#212): an ASG that still points at a deleted target group no longer fails `_checkTargetGroupELBAssociation` with `TargetGroupNotFound` (written to `error.txt`). Each target group is then read alone, and the deleted one is reported as `ASGTargetGroupELBExist` ("Target group not found: <arn>"). A deleted launch template in a mixed instances policy no longer fails `_checkAMIExist` either; it is reported as `ASGAMIExist` ("Launch template not found: <id> (<version>)"). The ASG checks also no longer fail on a missing `LoadBalancerNames`, `TargetGroupARNs`, `HealthCheckType` or launch template id. kuettai/service-screener-v2#141
- RDS MySQL/MariaDB (aws-samples#218): `MYSQL__innodb_open_files` no longer flags an `innodb_open_files` left at the engine default (shown as 0 before), `-1` (auto-sized) or a `{formula}`. Only a set value from 0 to 64 is flagged. kuettai/service-screener-v2#141
- No AWS credentials (and a missing `--profile`, expired or rejected keys, or an SSO sign-in that ran out) now print one line that says what is wrong and how to check it (`aws sts get-caller-identity`, `--profile <name>`), and exit with status 1, instead of a long traceback. `--debug 1` still shows the traceback. kuettai/service-screener-v2#141
- README: the report zip is `/tmp/service-screener-v2/output.zip` (it said `~/service-screener-v2/output.zip`), as `main.py` prints. kuettai/service-screener-v2#141
- Cloudscape UI: the root user shows as `User::root_id`, not `User::<b>root_id</b>`, on the Findings page, the service split panel, CSV exports and old-report framework pages. The AdminLTE report shows it in bold again (IAM page, Findings page, framework pages) instead of showing the `<b>` tags as text; any other markup in a resource name is still escaped. kuettai/service-screener-v2#138
- `--ztestmode yes`, `y`, `true` (and a real `True` or `1`) now also skip the CustomPage build in the fallback output path; it used to check only for `'1'`. Every on/off flag in `main.py` and `Screener.py` now goes through one helper, `utils/RunOptions.isTrue()`; the accepted values are unchanged. kuettai/service-screener-v2#137
- A repeat scan with a matching checkpoint and no terminal on stdin (scheduler, MCP, CI) no longer crashes with `EOFError` at the resume prompt. It starts a fresh scan, the same as `--resume 0`, and prints one line saying so. Pass `--resume 1` to resume. Interactive runs still ask. kuettai/service-screener-v2#129
- **EKS:** a cluster deleted between `list_clusters` and `describe_cluster` (or `list_tags_for_resource`) no longer fails the whole EKS scan. That cluster is skipped with one info line; the other clusters are still scanned. kuettai/service-screener-v2#129
- `tests/emulator/test_emu_eks.py` waits for each test's cluster to be deleted, so the next test's scan no longer reads a cluster that disappears mid-scan. kuettai/service-screener-v2#129
- Scheduler: `cdk synth` now installs openpyxl into the result-processor Lambda, so it no longer fails with `No module named 'openpyxl'` when the manual `pip install -t .` step was skipped. No Docker needed. kuettai/service-screener-v2#130
- Charts no longer leak from one service to another in the report. `Service.chartsConfig` was a class attribute, so every service scanned in the same worker shared it, and EC2's `EC2 Instance Utilization` chart showed on services scanned after EC2. It is now set per service object. kuettai/service-screener-v2#131
- `scripts/report-snapshot.py` replaces the event count of the CloudTrail threat checks with `{SAMPLED}`. They sample until a time budget runs out, so the count changed between two runs of the same scan. kuettai/service-screener-v2#131

### Removed

- Unused files: `poc/` (an empty npm lock file), `.vscode/` (an empty `settings.json`), the Cloud9 temp file `frameworks/MSR/.~c9_invoke_T7uTi.py`, and the unused `BOTOCORE_DIR` constant in `constants.py`. kuettai/service-screener-v2#136

## 2.6.0 - 2026-12-19

Changes since 2.5.0 (30 March 2026). 2.5.0 had 558 checks across 21 services. Checks and
services added from April to November 2026 by direct commits (for example ACM, CodeBuild,
EMR, Athena, AppSync, Access Analyzer, Security Hub and Inspector) are in the counts below
but not listed one by one; the lists cover the pull requests named.

### Highlights

- The Cloudscape report is now the default. `--beta` is retired. kuettai/service-screener-v2#114
- The scan needs less access: `SecurityAudit` + `ViewOnlyAccess` + a small extra-read policy, not `ReadOnlyAccess`. kuettai/service-screener-v2#120
- At scan start the scan checks its own role and warns if it can do too much or too little. kuettai/service-screener-v2#124
- Install with one script: `scripts/install.sh`. kuettai/service-screener-v2#123
- 1,386 checks across 58 services (558 across 21 at 2.5.0). About 135 of them came in December 2026 (1,251 on 1 December). kuettai/service-screener-v2#111 kuettai/service-screener-v2#113 kuettai/service-screener-v2#80
- The Modernize page is rebuilt from scan findings. kuettai/service-screener-v2#116
- New `--scan-groups` scans a named subset of services. kuettai/service-screener-v2#105
- New Findings by Check page in the report. kuettai/service-screener-v2#101
- Python dependencies are pinned to exact versions. Runs on Python 3.10 to 3.15.

### Upgrade notes and behaviour changes

Read these before you upgrade.

- **Report:** `index.html` is the Cloudscape report when `cloudscape-ui/dist` is built. The AdminLTE report moves to `index-legacy.html`. If the UI is not built, `index.html` stays AdminLTE and the scan prints a build hint. Scans never run npm now: build the UI once at setup (`scripts/install.sh` does it), and again after `git pull`; the scan warns when the build is older than its source. kuettai/service-screener-v2#114
- **`--beta` is ignored** and prints a warning. Drop it from your scripts. Content enrichment (AWS blog feeds) now runs whenever the UI is built; turn it off with `--disable-content-enrichment 1`, for example with no internet access. The GenAI "?" button on service pages is gone. kuettai/service-screener-v2#114
- **Node.js 22.22.0 or newer** is needed to build the report UI (React 19 and React Router 8). The build stops with a clear error on older Node. kuettai/service-screener-v2#98
- **Dependencies are pinned.** `requirements.txt` now uses exact versions (`==`), with `boto3` and `botocore` 1.45.5 as a pair. Run `pip install -r requirements.txt` again. Python 3.9 no longer works (boto3 needs 3.10).
- **Python 3.14 is supported.** On Linux the scan now starts its workers with `fork`, so 3.14 no longer crashes at start. kuettai/service-screener-v2#71
- **IAM:** the recommended scan permissions are now `SecurityAudit` + `ViewOnlyAccess` + [docs/iam/ServiceScreenerExtraRead.json](docs/iam/ServiceScreenerExtraRead.json), not `ReadOnlyAccess`, so the scan cannot read your data. The cross-account template and the scheduler job role use them; update the stack set and redeploy the scheduler. A few checks that need a data read (Lambda memory size, Glue connections) now say `Unable to evaluate` under the new set; attach the optional [docs/iam/ServiceScreenerOptionalDataRead.json](docs/iam/ServiceScreenerOptionalDataRead.json) to run them (see the README). `ReadOnlyAccess` still works. The ECS secret reference check now looks up SSM parameters with `ssm:DescribeParameters` (metadata) instead of `ssm:GetParameter`, and says `Unable to evaluate` when no reference can be looked up, not a pass. kuettai/service-screener-v2#120
- **Scan role check:** at scan start the scan checks the identity it runs as (per account in cross-account runs). It prints a warning and adds the IAM findings `scannerRoleOverPermissive` (admin, `*FullAccess`, `ReadOnlyAccess`, root, write or data-read statements) and `scannerRoleMissingPermissions` (reads the IAM policy simulator says may be missing). Read-only IAM calls, at most about 10 seconds, never stops the scan. Turn it off with `--skip-role-check 1`. kuettai/service-screener-v2#124
- **SQS:** a queue policy that allows `*` and is limited only by source IP or TLS now shows **FAIL** (it was INFO). kuettai/service-screener-v2#76
- **Glue:** `GlueVersionCurrent` now treats 6.x as current. Jobs on 3.0 to 5.x now **fail** as old. Jobs on 2.0 and below fail as end of life. kuettai/service-screener-v2#80
- **Lambda:** `lambdaRuntimeUpdate` now reports results. Before, it often skipped itself. It also flags runtimes that have a newer version, such as `python3.9`. Expect new findings. kuettai/service-screener-v2#80
- **ECR:** an open repository policy statement now shows FAIL. Scoped statements stay INFO. kuettai/service-screener-v2#74
- **EFS and API Gateway:** the file system policy and resource policy checks now grade the policy itself. Before, any policy passed. kuettai/service-screener-v2#75
- **RDS SQL Server:** a plain number for `max server memory` no longer crashes the check. You may see new "memory too high" findings that the crash hid. kuettai/service-screener-v2#78
- **EC2 SQL Server and Windows end-of-life checks** now fire. Before, they never fired or crashed. Expect new findings. kuettai/service-screener-v2#117
- **CloudWatch CIS metric filter checks** (`trailWOMA*`) now pass only when the filter's metric has an alarm. kuettai/service-screener-v2#113
- **Scheduler use case** (`usecases/scheduler`), before you redeploy:
  - `sts:AssumeRole` is limited to named roles. If your cross-account role has a custom name, set `CROSS_ACCOUNT_ROLE_NAMES`. The default list is `ServiceScreenerAutomationRole`, `ServiceScreenerAssumeRole` and `OrganizationAccountAccessRole`. kuettai/service-screener-v2#78
  - The scan image is built from this repo's source in CodeBuild at deploy time. The deployed commit must be on GitHub. The new ECR repo is kept after `cdk destroy`. A build costs about $0.03 and runs only when a new commit is deployed. `SCREENER_IMAGE` overrides it; `latest` is refused. kuettai/service-screener-v2#78 kuettai/service-screener-v2#82
  - The stack adds an S3 bucket for access logs of the results bucket, and the results bucket now requires TLS. kuettai/service-screener-v2#78
  - The scheduler and cross-account roles keep only the actions the code calls. The removed actions are listed in the scheduler README. kuettai/service-screener-v2#78
  - New network modes for accounts with VPC Block Public Access. The default is unchanged. NAT mode (`SSV2_NETWORK=nat`) costs about $36 a month and `cdk deploy` asks you to confirm it. kuettai/service-screener-v2#87 kuettai/service-screener-v2#97
  - `deploy.sh` checks `SERVICES`, `REGIONS` and `EMAIL_LIST` as exact names and trims spaces. The Service Quotas permission is no longer needed. kuettai/service-screener-v2#92 kuettai/service-screener-v2#93
  - The CDK update (`aws-cdk-lib` 2.278) narrows one generated IAM policy and moves generated handlers to newer runtimes. kuettai/service-screener-v2#77
- **Cross-account role template** (`usecases/crossAccounts`): `ExternalID` must be at least 16 letters or digits. kuettai/service-screener-v2#78

### Added

- 118 new checks that cover 140 Prowler checks we lacked, across EC2, IAM, S3, CloudTrail, CloudWatch, KMS, Bedrock and more; all read-only. kuettai/service-screener-v2#111
- 7 checks for secrets in plain text (API Gateway stage variables, CloudFormation outputs, Step Functions, Glue, SageMaker) and `iam.noSupportRole`. kuettai/service-screener-v2#113
- Modernize page built from scan findings: Graviton, newer generation, end of life and more. No new AWS calls. kuettai/service-screener-v2#116
- Modernize "Self-managed to managed" track and Cost Optimization Hub savings. kuettai/service-screener-v2#118
- `EC2LikelySelfManagedMessaging` reads SSM Inventory first; the page shows Confirmed or Likely. kuettai/service-screener-v2#119
- `--scan-groups` to scan named groups of services; `--scan-groups list` shows them. kuettai/service-screener-v2#105
- Findings by Check page: one row per check with its count. kuettai/service-screener-v2#101
- `scripts/install.sh`: one command sets up Python, the venv, the UI and a `screener` command. kuettai/service-screener-v2#123
- Scan role self-check (`scannerRoleOverPermissive`, `scannerRoleMissingPermissions`). kuettai/service-screener-v2#124
- Least-privilege IAM policy files in `docs/iam/` and `scripts/iam_policy_sync.py` to keep them in step with the code. kuettai/service-screener-v2#120
- EKS checks `eksVpcFlowLogsDisabled` and `eksWorkersInPublicSubnets`. kuettai/service-screener-v2#79
- EBS `EBSAdaptiveVolume`, `EBSTrimDisabled`, `EBSMultiAZCandidate`; Glue `GlueGravitonWorker`; Bedrock `bedrockNoAiBudget`. kuettai/service-screener-v2#80
- Bedrock long-term API key checks and GuardDuty AI Protection coverage. kuettai/service-screener-v2#68
- New EC2 and EKS checks, the IRDAI insurance framework and a WAFR report download. kuettai/service-screener-v2#64
- `WAFS2027` framework support. aws-samples/service-screener-v2#275
- 64 framework mappings for new and older rules; unmapped rules are listed in `frameworks/not_mappable.json`. kuettai/service-screener-v2#83
- `scripts/local-gate.sh` runs the pull request checks locally, with `--e2e` for the emulator scan. kuettai/service-screener-v2#121
- End-to-end scan on the AWS Emulator in CI, covering 42 services. kuettai/service-screener-v2#72
- CI test workflow: pytest on Python 3.13 to 3.15, report UI tests and build, Bandit. kuettai/service-screener-v2#70 kuettai/service-screener-v2#99
- `AGENTS.md` guides for coding agents and `docs/dev-agents.md`. kuettai/service-screener-v2#86 kuettai/service-screener-v2#90
- This changelog and `docs/RELEASING.md`. kuettai/service-screener-v2#84

### Changed

- Cloudscape is the default report; AdminLTE moves to `index-legacy.html`. kuettai/service-screener-v2#114
- Recommended scan permissions: `SecurityAudit` + `ViewOnlyAccess` + extra-read policy. kuettai/service-screener-v2#120
- README install is 24 lines, not 84; the long steps move to `docs/INSTALL.md` and `docs/iam/README.md`. kuettai/service-screener-v2#123
- Python dependencies pinned with `==`; `boto3` and `botocore` 1.45.5 as a pair.
- Report UI: React 19, React Router 8, Cloudscape components 3.0.1434; Node.js 22.22+ to build. kuettai/service-screener-v2#91 kuettai/service-screener-v2#98
- Report UI: `recharts` 3 and `jsdom` 28; Sankey charts show a tooltip. kuettai/service-screener-v2#77
- Re:Invent 2026 rule updates: S3 default storage class, Athena DuckDB, Glue 6, EBS `gp3a`/`io2a`, Lambda runtimes. kuettai/service-screener-v2#80
- SNS, Secrets Manager, ECR and EventBridge public-access checks share one policy helper. kuettai/service-screener-v2#74
- Scheduler image is built from repo source in CodeBuild. kuettai/service-screener-v2#82
- Scheduler network modes for VPC Block Public Access. kuettai/service-screener-v2#87
- The e2e scan uses AWS Emulator 1.0.1288, which takes Athena as rest-json. kuettai/service-screener-v2#115
- Dependabot watches pip, npm and GitHub Actions, with grouped updates. kuettai/service-screener-v2#76 kuettai/service-screener-v2#91 kuettai/service-screener-v2#99

### Fixed

- Python 3.14: the scan no longer crashes at start. kuettai/service-screener-v2#71
- A run without `--regions` asks for regions again instead of crashing. kuettai/service-screener-v2#88
- EC2 SQL Server and Windows end-of-life checks compared numbers to text. kuettai/service-screener-v2#117
- RDS `LatestInstanceGeneration` no longer crashes on an unknown family and keeps its DEPRECIATED verdict. kuettai/service-screener-v2#122
- RDS security group CIDR check judges the whole range, not only its first address. kuettai/service-screener-v2#122
- Lambda memory check used the wrong time window on hosts not on UTC. kuettai/service-screener-v2#122
- RDS and IAM crashes found in the e2e scan: unknown security group ids, policy versions with no document. kuettai/service-screener-v2#72 kuettai/service-screener-v2#113
- RDS `LatestInstanceGeneration` gives the same answer on every run. kuettai/service-screener-v2#81
- RDS SQL Server `max server memory` as a plain number no longer crashes the check. kuettai/service-screener-v2#78
- SQS and S3 wildcard checks skip Deny statements and read `NotPrincipal`. kuettai/service-screener-v2#76
- EFS and API Gateway policy checks grade the policy itself. kuettai/service-screener-v2#75
- `--frameworks WAFS2027` marks passed best practices as passed. kuettai/service-screener-v2#86
- Many low-severity accuracy fixes across 30 services, and policy evaluation fixes. aws-samples/service-screener-v2#272 aws-samples/service-screener-v2#273 aws-samples/service-screener-v2#275
- Athena managed query results encryption check. aws-samples/service-screener-v2#274
- Excel export no longer cuts the last 6 characters off each recommendation; S3 checks fixed and faster. kuettai/service-screener-v2#67
- OpenSearch reference links. kuettai/service-screener-v2#66
- MCP server finds the repo from any folder and never waits on a prompt. kuettai/service-screener-v2#88
- Scheduler: spaces in comma lists, and config delete cleans up the topic. kuettai/service-screener-v2#92
- Flaky tests. kuettai/service-screener-v2#70 kuettai/service-screener-v2#81

### Security

- The scan no longer needs data-read access (`ReadOnlyAccess`). kuettai/service-screener-v2#120
- Glue connection passwords are never pulled; Bedrock agent instructions are dropped right after the call. kuettai/service-screener-v2#113
- Reports escape AWS resource names, tags and finding text. kuettai/service-screener-v2#75
- Outside links in the report open with `rel="noopener noreferrer nofollow"`. kuettai/service-screener-v2#70
- RDS SQL Server memory setting is parsed without `eval`. kuettai/service-screener-v2#76
- A GitHub workflow quotes file names it is given. kuettai/service-screener-v2#76
- Scheduler and cross-account use cases: least-privilege IAM, pinned images, longer `ExternalID`. kuettai/service-screener-v2#78
- wa-summarizer trusts only `fs_read`; Kiro asks before writes and shell commands. kuettai/service-screener-v2#88
- Report UI: high-severity alerts fixed in `lodash`, `@remix-run/router`, `source-map-js` and `rollup`; `npm audit` shows 0. kuettai/service-screener-v2#69 kuettai/service-screener-v2#77
- Bandit fails CI on high findings; a test no longer uses `yaml.load`. kuettai/service-screener-v2#70 kuettai/service-screener-v2#100

### Removed

- `--beta` (accepted, ignored, prints a warning). kuettai/service-screener-v2#114
- The GenAI "?" button on service pages. kuettai/service-screener-v2#114
- The npm build during each scan; build the UI once at setup. kuettai/service-screener-v2#114
- The Service Quotas permission for the scheduler `deploy.sh`. kuettai/service-screener-v2#93
- The `q-dev/` folder, replaced by `AGENTS.md` and `docs/dev-agents.md`. kuettai/service-screener-v2#86
