# AGENTS.md: run Service Screener

Changing the code? Read [docs/dev-agents.md](docs/dev-agents.md).
Before a pull request, run `scripts/local-gate.sh --e2e` and paste its results block.

This file tells a coding agent how to run Service Screener v2. People can use it too.
The full human guide is [README.md](README.md).

## What it is

Service Screener scans one AWS account (or many) and writes a local HTML report.
It checks resources against AWS best practices and the Well-Architected pillars.

Tenet: minimal setup, and AWS read APIs only. It never changes your resources.

Two small writes are by design:

- Each run creates an empty CloudFormation stack named `ssv2-<id>` as an audit marker
  (`utils/CfnTrail.py`). It holds no resources. `--ztestmode 1` skips it. The tool does
  not delete it (the delete call in `main.py` is commented out), so one stack stays per
  run. See Clean up.
- `--crossAccounts 1` with `--regions ALL` or an opt-in region (one outside the 17 default
  regions) switches the IAM STS token version to v2 while it assumes roles, then switches
  it back (`utils/CrossAccountsValidator.py`). With default regions it logs
  `Default region(s) detected, no need to change` and changes nothing.

## Prerequisites

- Python 3.13 or newer (`setup.py` `python_requires`; older versions get fewer security
  fixes). CI tests 3.13, 3.14 and 3.15.
- `boto3` and `botocore` pinned together in `requirements.txt` (1.44.16 or newer). Older
  botocore drops fields some checks need.
- Node.js 22.22+ and npm, to build the Cloudscape UI (the default report) once at setup.
  If `cloudscape-ui/dist/index.html` is missing, the scan writes the AdminLTE report as
  `index.html` and prints the build command. The scan never runs npm itself, so rebuild
  after you change or pull `cloudscape-ui/`.
- An IAM identity with the AWS managed policies `SecurityAudit` and `ViewOnlyAccess`, the
  customer managed policy [docs/iam/ServiceScreenerExtraRead.json](docs/iam/ServiceScreenerExtraRead.json),
  plus `cloudformation:CreateStack` on `ssv2-*` stacks. `ReadOnlyAccess` also works but can
  read data. A new boto3 call in a check must pass `tests/test_iam_policy_sync.py`; see
  `scripts/iam_policy_sync.py`. The tool does not call
  `cloudformation:DeleteStack` today; you need it only to clean up the marker stacks.
- No AWS account? Run it on the local AWS Emulator: see "AWS Emulator tests" in
  [docs/dev-agents.md](docs/dev-agents.md#aws-emulator-tests).
- For `--crossAccounts 1`: `iam:SetSecurityTokenServicePreferences` and `sts:AssumeRole`
  on the target roles. See [usecases/crossAccounts/AGENTS.md](usecases/crossAccounts/AGENTS.md).

## Install

Run from a shell with AWS credentials. CloudShell works. The venv sits one folder above
the clone, as in the README.

```bash
mkdir -p ~/ssv2 && cd ~/ssv2
python3 -m venv .
. bin/activate
python -m pip install --upgrade pip
git clone https://github.com/aws-samples/service-screener-v2.git
cd service-screener-v2
pip install -r requirements.txt
# Cloudscape UI, the default report (needs Node.js 22.22+):
(cd cloudscape-ui && npm ci && npm run build)
python main.py --help
```

`--help` must print `usage: Screener [-h] [-r REGIONS] [-s SERVICES] ...`.

## Run

Always run `main.py` from the repo root. Paths are built from the working directory.

```bash
# Check who you are first. Confirm this is the account the user wants scanned.
aws sts get-caller-identity

# One region, all default services, Cloudscape UI, no prompts
python main.py --regions ap-southeast-1 --resume 0

# Two regions, two services
python main.py --regions ap-southeast-1,us-east-1 --services rds,iam --resume 0

# Fast scan: skip Trusted Advisor, Cost Optimization Hub and other custom pages
python main.py --regions us-east-1 --services ec2,iam,s3 --disable-custom-pages 1 --resume 0

# All enabled regions: it asks "Do you want to process?", so pipe "y"
echo y | python main.py --regions ALL --resume 0
```

Most used flags (from `utils/ArguParser.py`):

| Flag | Value | Notes |
|---|---|---|
| `--regions`, `-r` | `us-east-1,eu-west-1` or `ALL` | Omit it and the tool lists the enabled regions and reads a comma list from stdin. With no stdin it stops with `EOFError`. Always pass it. |
| `--services`, `-s` | `s3,iam` or `ALL` | Default is every supported service. |
| `--profile`, `-p` | profile name | Uses the default credential chain if omitted. |
| `--frameworks` | `MSR,FTR,SSB,WAFS,CIS,NIST,RMiT,SPIP,RBI` (default) | Folder names in `frameworks/`, case sensitive. `WAFS2027`, `SOC2`, `AAIL`, `IRDAI`, `PBMY` are opt-in. |
| `--suppress_file`, `-u` | path to JSON | See below. Underscore, not dash: `--suppress-file` fails with `unrecognized arguments`. |
| `--tags` | `env=prod%department=hr,coe` | Only scan resources with these tags. |
| `--crossAccounts` | `1` | Reads `crossAccounts.json` in the repo root. |
| `--others` | JSON string | Well-Architected Tool workload and MPE id. See README. |
| `--resume` | `1` or `0` | `0` = fresh scan. Pass it so a stale checkpoint never prompts. |
| `--sequential` | `1` | No worker pool. Use it on macOS if the scan hangs. |
| `--workerCounts` | `4` (default) | Parallel workers. |
| `--disable-custom-pages` | `1` | Skips TA, COH, Findings and Modernize pages. |
| `--skip-cost-explorer` | `1` | Sends no Cost Explorer request (USD 0.01 each, 9 per account by default). See `docs/COST.md`. |

Boolean flags take `1`, `true` or `yes` (see `CLI_TRUE_KEYWORD_ARRAY` in `constants.py`).

## Output

| Path | What |
|---|---|
| `output.zip` | The whole report. Unzip it and open `aws/<account-id>/index.html`. |
| `adminlte/aws/<account-id>/index.html` | Report entry page: the Cloudscape UI. `index-legacy.html` is the AdminLTE UI. Without the Cloudscape build, `index.html` is AdminLTE. |
| `adminlte/aws/<account-id>/api-full.json` | Findings, summaries and framework data as JSON. |
| `adminlte/aws/<account-id>/api-raw.json` | Every check result per resource, passes included. Frameworks such as `WAFS2027` read it. |
| `adminlte/aws/<account-id>/all.csv` | One line per scanned resource: `region;driver;name;status`. Status is `-1` if any check failed, else `1`. Not one line per finding. |
| `adminlte/aws/<account-id>/workItem.xlsx` | Findings as a spreadsheet. |
| `logs/ssv2-<timestamp>.log` | Full console log of the run. |

A good run ends with `Pages generated, download output.zip to view`.

## Clean up

Each run leaves an empty `ssv2-<id>` stack in the first region of `--regions`
(`us-east-1` for `ALL`). Delete them when the user is done (needs
`cloudformation:DeleteStack`):

```bash
aws cloudformation list-stacks --region <region> --stack-status-filter CREATE_COMPLETE \
  --query "StackSummaries[?starts_with(StackName, 'ssv2-')].[StackName,TemplateDescription]" --output text
aws cloudformation delete-stack --region <region> --stack-name ssv2-<id>
```

Delete only stacks whose description starts with `[aws-gh-ss-v2] Service Screener V2`. Then
remove local output the user no longer needs: `output.zip`, `adminlte/aws/<account-id>/`,
`__fork/`, `logs/`, `usecases/wa-summarizer/wafr_report/`.

## Other uses

- Cross-account and org scans: [crossAccounts](usecases/crossAccounts/AGENTS.md),
  [accountsWithinOrganization](usecases/accountsWithinOrganization/AGENTS.md).
- Scheduled scans in your account: [scheduler](usecases/scheduler/AGENTS.md).
- MCP server for AI assistants: [mcp](usecases/mcp/AGENTS.md).
- AI summary reports from a scan: [wa-summarizer](usecases/wa-summarizer/AGENTS.md).

## Suppressions

Hide known exceptions with a JSON file. Format: [docs/Suppressions.md](docs/Suppressions.md).
Example: [docs/suppressions-example.json](docs/suppressions-example.json).

```bash
python main.py --regions us-east-1 --services s3 --suppress_file ./suppressions.json --resume 0
```

## Safety rules for agents

1. Use read-only credentials. Never use admin or write credentials when read-only will do.
2. Run `aws sts get-caller-identity` and confirm the account with the user before a scan.
3. Never commit `output.zip`, `adminlte/aws/<account-id>/`, `__fork/`, `logs/`,
   `usecases/wa-summarizer/wafr_report/`, `crossAccounts.json` or any credential.
   `.gitignore` covers most of these, not `wafr_report/` (every scan writes a PDF with
   account data there); check `git status`.
4. The report holds account IDs, resource names and findings. Keep it local.
   Do not upload it to a public bucket, website or gist.
5. Do not run a remediation the report suggests unless the user asks for that exact change.
