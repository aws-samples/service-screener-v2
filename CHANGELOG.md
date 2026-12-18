# Changelog

All notable changes to Service Screener v2 are listed here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Version numbers follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Highlights

- Runs on Python 3.14. Python 3.9 to 3.13 work as before.
- New checks for EKS, EBS, Glue and Bedrock, and rule updates for AWS re:Invent 2026 launches.
- Public-access checks for SQS, S3, SNS, Secrets Manager, ECR, EventBridge, EFS and API Gateway now read the policy the same way, with fewer false results.
- Reports escape AWS names and tags, and open outside links safely.
- The scheduler use case uses fewer IAM permissions and builds its scan image from this repo's source.

### Upgrade notes and behaviour changes

Read these before you upgrade.

- **Python 3.14 is supported.** On Linux the scan now starts its workers with `fork`, so 3.14 no longer crashes at start. ([#71](https://github.com/kuettai/service-screener-v2/pull/71))
- **boto3 1.44.16 or newer is required.** Run `pip install -r requirements.txt` again. `bedrockNoAiBudget` needs 1.44.17; below that it finds no budgets. ([#80](https://github.com/kuettai/service-screener-v2/pull/80))
- **SQS:** a queue policy that allows `*` and is limited only by source IP or TLS now shows **FAIL** (it was INFO). ([#76](https://github.com/kuettai/service-screener-v2/pull/76))
- **Glue:** `GlueVersionCurrent` now treats 6.x as current. Jobs on 3.0 to 5.x now **fail** as old. Jobs on 2.0 and below fail as end of life. ([#80](https://github.com/kuettai/service-screener-v2/pull/80))
- **Lambda:** `lambdaRuntimeUpdate` now reports results. Before, it often skipped itself. It also flags runtimes that have a newer version, such as `python3.9`. Expect new findings. ([#80](https://github.com/kuettai/service-screener-v2/pull/80))
- **ECR:** an open repository policy statement now shows FAIL. Scoped statements stay INFO. ([#74](https://github.com/kuettai/service-screener-v2/pull/74))
- **EFS and API Gateway:** the file system policy and resource policy checks now grade the policy itself. Before, any policy passed. ([#75](https://github.com/kuettai/service-screener-v2/pull/75))
- **RDS SQL Server:** a plain number for `max server memory` no longer crashes the check. You may see new "memory too high" findings that the crash hid. ([#78](https://github.com/kuettai/service-screener-v2/pull/78))
- **IAM:** the recommended scan permissions are now `SecurityAudit` + `ViewOnlyAccess` + [docs/iam/ServiceScreenerExtraRead.json](docs/iam/ServiceScreenerExtraRead.json), not `ReadOnlyAccess`, so the scan cannot read your data. The cross-account template and the scheduler job role use them; update the stack set and redeploy the scheduler. A few checks that need a data read (Lambda memory size, Glue connections) now say `Unable to evaluate` under the new set; attach the optional [docs/iam/ServiceScreenerOptionalDataRead.json](docs/iam/ServiceScreenerOptionalDataRead.json) to run them (see the README). `ReadOnlyAccess` still works. The ECS secret reference check now looks up SSM parameters with `ssm:DescribeParameters` (metadata) instead of `ssm:GetParameter`, and says `Unable to evaluate` when no reference can be looked up, not a pass.
- **Scan role check:** at scan start the scan checks the identity it runs as (per account in cross-account runs). It prints a warning and adds the IAM findings `scannerRoleOverPermissive` (admin, `*FullAccess`, `ReadOnlyAccess`, root, write or data-read statements) and `scannerRoleMissingPermissions` (reads the IAM policy simulator says may be missing). Read-only IAM calls, at most about 10 seconds, never stops the scan. Turn it off with `--skip-role-check 1`.
- **Scheduler use case** (`usecases/scheduler`), before you redeploy:
  - `sts:AssumeRole` is limited to named roles. If your cross-account role has a custom name, set `CROSS_ACCOUNT_ROLE_NAMES`. The default list is `ServiceScreenerAutomationRole`, `ServiceScreenerAssumeRole` and `OrganizationAccountAccessRole`. ([#78](https://github.com/kuettai/service-screener-v2/pull/78))
  - The scan image is pinned by digest, not `:latest`. Set `SCREENER_IMAGE` to use your own image; `latest` is refused. ([#78](https://github.com/kuettai/service-screener-v2/pull/78))
  - The stack adds a new S3 bucket for access logs of the results bucket, and the results bucket now requires TLS. ([#78](https://github.com/kuettai/service-screener-v2/pull/78))
  - The scheduler and cross-account roles keep only the actions the code calls. The removed actions are listed in the scheduler README. ([#78](https://github.com/kuettai/service-screener-v2/pull/78))
  - The scan image is now built from this repo's source in CodeBuild at deploy time. The deployed commit must be on GitHub; local changes that are not pushed are not in the image. The new ECR repo is kept after `cdk destroy`. A build costs about $0.03 and runs only when a new commit is deployed. `SCREENER_IMAGE` still overrides it. ([#82](https://github.com/kuettai/service-screener-v2/pull/82))
  - The scheduler README diagram now shows the CodeBuild and ECR image build and the access-log bucket. ([#85](https://github.com/kuettai/service-screener-v2/pull/85))
  - The CDK update (`aws-cdk-lib` 2.278) narrows one generated IAM policy and moves generated handlers to newer runtimes. ([#77](https://github.com/kuettai/service-screener-v2/pull/77))
- **Cross-account role template** (`usecases/crossAccounts`): `ExternalID` must be at least 16 letters or digits. ([#78](https://github.com/kuettai/service-screener-v2/pull/78))
- **Report UI:** moved to React Router 7. An unknown page address now logs one browser warning. Sankey charts now show a tooltip on hover. ([#77](https://github.com/kuettai/service-screener-v2/pull/77))

### New checks

- EKS `eksVpcFlowLogsDisabled`: the cluster's VPC has no flow logs. ([#79](https://github.com/kuettai/service-screener-v2/pull/79))
- EKS `eksWorkersInPublicSubnets`: a node group runs in a public subnet. Public subnets given only to the cluster get a review result. ([#79](https://github.com/kuettai/service-screener-v2/pull/79))
- EBS `EBSAdaptiveVolume`: suggests `io2a` for io2 and `gp3a` for large gp3 volumes. ([#80](https://github.com/kuettai/service-screener-v2/pull/80))
- EBS `EBSTrimDisabled`: TRIM is off on a volume that has snapshots. ([#80](https://github.com/kuettai/service-screener-v2/pull/80))
- EBS `EBSMultiAZCandidate`: info only. ([#80](https://github.com/kuettai/service-screener-v2/pull/80))
- Glue `GlueGravitonWorker`: a Glue 6.0+ job does not use Graviton workers. ([#80](https://github.com/kuettai/service-screener-v2/pull/80))
- Bedrock `bedrockNoAiBudget`: Bedrock is in use but there is no AI cost budget. Budgets kept in an Organizations management account are not seen from member accounts. ([#80](https://github.com/kuettai/service-screener-v2/pull/80))

Framework mappings: 64 new entries across 9 frameworks, covering the new EKS checks, `bedrockNoAiBudget`, `EBSMultiAZCandidate` and 43 older rules. Rules with no mapping are listed with a reason in `frameworks/not_mappable.json`. ([#83](https://github.com/kuettai/service-screener-v2/pull/83))

The EKS checks need only `ec2:DescribeFlowLogs` and `ec2:DescribeRouteTables`, both in `ReadOnlyAccess`.

### Updated checks

- S3 `ObjectsInIntelligentTier`: reads the bucket's default storage class first. ([#80](https://github.com/kuettai/service-screener-v2/pull/80))
- Athena: DuckDB workgroups count as current. Their limit check looks at `max-dpu-count`. ([#80](https://github.com/kuettai/service-screener-v2/pull/80))
- EBS IOPS checks include `gp3a` and `io2a`. ([#80](https://github.com/kuettai/service-screener-v2/pull/80))
- Glue `GlueVersionCurrent` and Lambda `lambdaRuntimeUpdate`: see the upgrade notes. ([#80](https://github.com/kuettai/service-screener-v2/pull/80))
- SNS, Secrets Manager, ECR and EventBridge public-access checks use the shared policy helper. SNS default topic policies no longer show as public. ([#74](https://github.com/kuettai/service-screener-v2/pull/74))
- SQS and S3 wildcard checks skip Deny statements and handle `NotPrincipal` and a single `Statement` object. ([#76](https://github.com/kuettai/service-screener-v2/pull/76))
- S3 `PublicAccessDocumentation` works out access on its own, so its result no longer depends on check order. ([#76](https://github.com/kuettai/service-screener-v2/pull/76))
- IAM: a policy version with no document no longer stops the scan. ([#72](https://github.com/kuettai/service-screener-v2/pull/72))
- RDS `LatestInstanceGeneration`: gives the same answer on every run, and compares generations as numbers. ([#81](https://github.com/kuettai/service-screener-v2/pull/81))
- `WAFS2027` framework: the scan now writes `api-raw.json` on the normal output path, so best practices whose checks passed are marked as passed. Before, `--frameworks WAFS2027` warned it could not read the results and marked nothing as passed. ([#86](https://github.com/kuettai/service-screener-v2/pull/86))

### Security fixes

- Reports escape AWS resource names, tags and finding text. ([#75](https://github.com/kuettai/service-screener-v2/pull/75))
- Outside links in the report open in a new tab with `rel="noopener noreferrer nofollow"`. ([#70](https://github.com/kuettai/service-screener-v2/pull/70))
- RDS SQL Server: the memory setting is read with a small number parser, not `eval`. ([#76](https://github.com/kuettai/service-screener-v2/pull/76))
- A GitHub workflow now quotes file names it is given. ([#76](https://github.com/kuettai/service-screener-v2/pull/76))
- Scheduler and cross-account use cases: least-privilege IAM, pinned images and a longer `ExternalID`. ([#78](https://github.com/kuettai/service-screener-v2/pull/78))

### Dependencies

- Report UI: high-severity alerts fixed in `lodash`, `@remix-run/router`, `source-map-js` and `rollup`. ([#69](https://github.com/kuettai/service-screener-v2/pull/69))
- Report UI: `react-router-dom` 6 to `react-router` 7.18.7, `recharts` 2 to 3.11.3, `jsdom` 23 to 28 (dev). `npm audit` now shows 0. ([#77](https://github.com/kuettai/service-screener-v2/pull/77))
- Scheduler: `aws-cdk-lib` 2.154.0 to 2.278.0, `constructs` 10.5.0 or newer. ([#77](https://github.com/kuettai/service-screener-v2/pull/77))
- `boto3` 1.44.16 or newer. ([#80](https://github.com/kuettai/service-screener-v2/pull/80))
- `beautifulsoup4` added to `requirements.txt`. ([#70](https://github.com/kuettai/service-screener-v2/pull/70))
- Dependabot now watches pip, npm and GitHub Actions. ([#76](https://github.com/kuettai/service-screener-v2/pull/76))

### CI and testing

- New test workflow: `pytest` and the report UI tests and build. Bandit fails on high findings. Actions are pinned. ([#70](https://github.com/kuettai/service-screener-v2/pull/70))
- `pytest` runs on Python 3.13 and 3.14. ([#71](https://github.com/kuettai/service-screener-v2/pull/71))
- New end-to-end scan on the AWS Emulator, covering 42 services. A short set runs on pull requests, the full set on `main`. ([#72](https://github.com/kuettai/service-screener-v2/pull/72))
- The end-to-end scan runs on Python 3.14. `git blame` skips the #71 re-indent. ([#73](https://github.com/kuettai/service-screener-v2/pull/73))
- The end-to-end scan pins boto3 for the emulator and fails on `SerializationException`. ([#80](https://github.com/kuettai/service-screener-v2/pull/80))
- CDK tests now run in CI instead of being skipped. ([#78](https://github.com/kuettai/service-screener-v2/pull/78))
- Fixed flaky tests. ([#70](https://github.com/kuettai/service-screener-v2/pull/70))
- Seed scripts use their own temp folder per run, so two runs do not clash. ([#81](https://github.com/kuettai/service-screener-v2/pull/81))
- The framework validator warns, without failing, on a rule with no mapping that is not in `frameworks/not_mappable.json`. ([#83](https://github.com/kuettai/service-screener-v2/pull/83))
- New `AGENTS.md` files tell coding agents how to run the tool and each use case; `docs/dev-agents.md` covers changing the code and replaces `q-dev/`. `.gitignore` no longer hides new test files. ([#86](https://github.com/kuettai/service-screener-v2/pull/86))
- The `AGENTS.md` files match #87 and #88: scheduler network modes and VPC Block Public Access, stack-owned log groups, the MCP server path and `mcp<2` pin, the cross-account `RoleName` default, and the wa-summarizer trusted tools. Steps checked in a real account or on the AWS Emulator. ([#90](https://github.com/kuettai/service-screener-v2/pull/90))
- New `scripts/local-gate.sh` runs the PR checks locally the way CI does (pytest, Bandit, UI tests and build, validators, README check count, and the end-to-end scan with `--e2e`) and prints a results block for the PR body.
