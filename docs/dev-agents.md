# Developing Service Screener: guide for coding agents

Read this before you change code in this repo. It works for any coding agent (Kiro, Claude
Code, Codex, Copilot, Amazon Q) and for people.

- Running the tool, not changing it? Read [../AGENTS.md](../AGENTS.md).
- Long human guide with full code samples: [DevelopmentGuide.md](DevelopmentGuide.md).
- Every `reporter.json` field: [reporter.md](reporter.md).

## Tenets

- Read-only. Checks call `describe`, `get` and `list` APIs only. No check may create,
  change or delete a customer resource. The one write is the empty `ssv2-*` marker stack in
  `utils/CfnTrail.py`.
- Minimal setup. No new service, agent or credential for the user to install.
- Fail closed. If a check cannot read what it needs (for example `AccessDenied`), it reports
  `[0, 'Unable to evaluate ...']`. It never reports a pass.

## Repo map

| Path | What it holds |
|---|---|
| `main.py` | Entry point: parses flags, loops accounts, runs services in a worker pool, builds output. |
| `Screener.py` | Loads `services.<svc>.<Svc>` by name and runs `advise()` per region. |
| `constants.py` | Paths. `ROOT_DIR` is the working directory, so run from the repo root. |
| `utils/ArguParser.py` | Every CLI flag and the default `--services` list. |
| `utils/Config.py` | Shared state, `GLOBAL_SERVICES` (`iam`, `cloudfront`), `KEYWORD_SERVICES` (`lambda` lives in `services/lambda_/`). |
| `utils/Tools.py` | `_pi`, `_info`, `_warn`, `htmlLink()`, `EXTERNAL_LINK_REL`. |
| `utils/PolicyPrincipal.py`, `utils/Policy.py` | Shared IAM and resource-policy parsing. Reuse these for public-access checks. |
| `utils/CheckRunner.py`, `run_check.py` | Run one check or one service, on AWS or on the AWS Emulator. |
| `utils/Checkpoint.py` | Resume support (`--resume`). Services call `Service.registerItems()` (`services/Service.py`) before detail fetches. |
| `utils/RemediationResolver.py` | Fills `{ResourceName}` and similar in `remediation` commands. |
| `utils/OutputGenerator.py`, `services/Reporter.py`, `services/PageBuilder.py` | Build the HTML, JSON, CSV and Excel output. |
| `utils/services-template/` | Scaffold used by `scripts/CreateService.py`. |
| `services/Service.py`, `services/Evaluator.py` | Base classes for a service and a driver. |
| `services/<svc>/<Svc>.py` | Service class: makes clients, lists resources, runs drivers. |
| `services/<svc>/drivers/*.py` | Drivers: one class per resource type, one `_check<Name>` method per check. |
| `services/<svc>/<svc>.reporter.json` | Metadata for every check the drivers can emit. |
| `services/<svc>/simulation/` | `create_test_resources.sh`, `cleanup_test_resources.sh`, `README.md`: seed misconfigured resources. |
| `frameworks/<NAME>/map.json` | Maps framework controls to `<svc>.<check>`. `frameworks/not_mappable.json` lists checks left out on purpose. |
| `cloudscape-ui/` | React UI, the default report (Vite, Vitest). |
| `adminlte/`, `templates/` | Legacy HTML report assets. |
| `tests/` | Pytest. `tests/test_stub_*.py` use botocore `Stubber`. `tests/emulator/` needs the AWS Emulator. |
| `scripts/` | `validate_reporter.py`, `validate_frameworks.py`, `e2e-emulator.sh`, `CreateService.py`, helpers. |
| `usecases/` | crossAccounts, accountsWithinOrganization, scheduler (CDK), mcp, wa-summarizer. Each has an `AGENTS.md`. |

## How a scan runs

1. `main.py` reads flags, builds a boto3 session, and for `--crossAccounts 1` assumes roles.
2. For each service, `Screener.scanByService()` runs `<Svc>(region).advise()` in a pool
   (global services run once, in `us-east-1`).
3. `advise()` lists resources, makes one driver per resource and calls `driver.run()`.
   `Evaluator.run()` calls every `_check*` method.
4. A check writes `self.results['<CheckName>'] = [status, detail]`.
   `-1` = finding, `0` = info or could not evaluate, `1` = pass.
5. `Reporter.py` keeps only `-1` results and reads their text from `<svc>.reporter.json`.
   A name with no reporter entry is dropped with a warning.
6. Framework pages read `map.json`. Output goes to `adminlte/aws/<account-id>/` and `output.zip`.

### framework_<NAME> in api-full.json

`metadata` and `summary` keep their old shape. `controls` holds one entry per
control, in map order, as plain data. Reports made before this had a `details`
list instead: one `[category, section, status, checksHtml, referencesHtml]` row
per control. The UI still reads `details` when `controls` is missing; the scan
no longer writes it (the AdminLTE framework page keeps the HTML).

```json
{"id": "CloudTrail.1", "title": "", "category": "CloudTrail.", "section": "1", "status": -1,
 "checks": [{"service": "cloudtrail", "check": "NeedToEnableCloudTrail", "status": "fail"}],
 "references": [{"title": "AWS Docs", "url": "https://docs.aws.amazon.com/..."}]}
```

- `id`: `category + section` when the category ends with `.` (CIS, NIST, MSR);
  `category-section` when the section is only `BPnn` or a number (WAFS, AAIL, RMiT);
  else the section's own id (`DS.1`, `CC1.1`, `FND01-BP01`).
- `title`: the text after the id in the section key (`CC1.1 - <title>`,
  `FND01-BP01 <title>`), so SOC2 and WAFS2027 have one; else the map's optional
  top-level `titles` object (section key -> title; IRDAI). WAFS takes it from the
  WA Tool lens when the scan can read it. Empty string when unknown.
- `status`: `1` compliant, `-1` need attention, `0` not available (same as the old `details[2]`).
- `checks[].status`: `fail`, `pass` or `notRun` (base frameworks: a check of a scanned
  service that is not in the failure summary counts as passed; a check of a service
  the scan did not cover is `notRun`, while the AdminLTE page shows it as passed); WAFS2027 uses its outcomes (`fail`, `pass`,
  `notEvaluated`, `unreadable`, `suppressed`, `notRun`, `evidence`). `$length` entries
  have `check: "$length"`. Affected resources stay in `<service>.summary.<check>`.
- `references`: links of the failed checks, deduped by URL, first title kept.
  Only `http(s)` URLs are kept; titles are plain text (entities decoded, tags removed).

A framework class can add keys with `apiExtras()` (`frameworks/Framework.py`).
Only `framework_PBMY` (opt-in) uses it today: `kpi` is a list of
`{"id", "label", "value", "status", "note"}`, counted from findings already in
the report, with no AWS call. `status` is `evaluated`, or `notEvaluated` with
`value: null` when the source service was not scanned or no check covers it yet.

## Add or change a check

1. Read the service class, its drivers, its reporter file, its simulation and its tests.
   Look for an existing check that already covers the idea. Do not add a duplicate.
2. Pick the driver for the resource type. Add `def _check<CheckName>(self):`.
   Names are camelCase (the code came from PHP). A method without the `_check` prefix never runs.
   A new driver copies the constructor of a nearby one (for example
   `services/sqs/drivers/SqsQueueDriver.py`): keep the resource and clients on `self`, call
   `self.addII()` for inventory fields, set `self._resourceName`, then `self.init()`. Clients
   come from `self.ssBoto.client('<svc>', config=self.bConfig)` in the service class. Tag
   filters use `self.resourceHasTags(tags)` (`services/Service.py`). Full samples: [DevelopmentGuide.md](DevelopmentGuide.md).
3. Use data the service class already fetched. If you need a new API call, add it in the
   service class or memoize it (`self._memo`, `self._sharedMemo` in `Evaluator`). Read-only
   APIs only. Handle pagination.
4. Handle errors. On `AccessDenied` and similar codes, return `[0, 'Unable to evaluate: ...']`.
   Never `[1, ...]` when you could not read the data.

   ```python
   try:
       tags = self.sqs_client.list_queue_tags(QueueUrl=self.queue_url).get('Tags', {})
   except botocore.exceptions.ClientError as e:
       self.results['OwnerTag'] = [0, f"Unable to evaluate ({e.response['Error']['Code']})"]
       return
   ```
5. Add the entry to `services/<svc>/<svc>.reporter.json` (fields below). The key must equal
   the name you write into `self.results`.
6. Map it in at least one `frameworks/<NAME>/map.json`, or add `"<svc>.<CheckName>": "<reason>"`
   to `frameworks/not_mappable.json`. Otherwise `scripts/validate_frameworks.py` warns
   `'<svc>.<CheckName>' is not mapped in any framework`. The warning does not fail CI;
   fix it anyway. A map entry to a check that does not exist DOES fail: the report would
   show it as a green "compliant" tick.
7. Write tests (see Testing): a Stubber test for each branch, and an emulator flag -> fix ->
   re-run test when the emulator supports the API. `.gitignore` used to hide new
   `test*` files under `tests/`; it no longer does. Still check that `git status` lists
   your new test file before you commit.
8. If the service has a simulation, add the misconfigured resource to
   `create_test_resources.sh` and remove it in `cleanup_test_resources.sh`.
9. Add a line to `CHANGELOG.md` under `## [Unreleased]` (see PR rules).
10. Run the validators and tests below.

### reporter.json fields

Checked by `scripts/validate_reporter.py`:

| Field | Required | Values |
|---|---|---|
| `category` | yes | Exactly one of `S R O P C T` (one pillar per rule; `RS` is rejected). `T` = custom page. |
| `^description` | yes | Long text. Use `{$COUNT}` for the number of failing resources. |
| `shortDesc` | yes | Short label. |
| `criticality` | yes | One of `H`, `M`, `L`, `I`. |
| `downtime`, `slowness`, `additionalCost`, `needFullTest` | no | `-1` (depends), `0` (no), `1` (yes). All three of downtime, additionalCost, needFullTest at `0` = "quick win". |
| `ref` | no | List of `"[Text]<https://...>"`. Bad entries are dropped silently. |
| `remediation` | yes (key) | One shell command or `null`. Placeholders: `{ResourceArn}`, `{ResourceId}`, `{ResourceName}`, `{Region}`, `{AccountId}`. |
| `remediation_risk` | yes (key) | `low`, `medium`, `high`; `null` when `remediation` is `null`. |
| `remediation_doc` | yes (key) | `null` or a `https://docs.aws.amazon.com/` URL. |

[reporter.md](reporter.md) has one section per key, the three `remediation*` keys included.
`tests/test_reporter_docs.py` fails when a key used in any `reporter.json` has no section.

Criticality guide: `H` for a real security or data-loss risk, `M` for an important best
practice, `L` for a minor gain, `I` for information only.

### Add a new service

```bash
python3 scripts/CreateService.py -s <boto3-service-name>
```

It writes `services/<svc>/<Svc>.py`, `<svc>.reporter.json` and `drivers/<Svc>Common.py` from
`utils/services-template/`. Then:

- Add the folder name to the `services` default string in `utils/ArguParser.py`.
- If the name is a Python keyword, add it to `KEYWORD_SERVICES` in `utils/Config.py` and name
  the folder `<svc>_`. If it is global, add it to `GLOBAL_SERVICES`.
- Add a simulation. If its seed works on the emulator, add the service to `FULL_SERVICES`
  in `scripts/e2e-emulator.sh`.
- Follow every step of "Add or change a check" for each check.

## Testing

Use a venv one folder above the clone (as in `../AGENTS.md`). Run from the repo root.

### Local gate (all PR checks in one run)

`scripts/local-gate.sh` runs the checks below the way CI does and prints a
`Local test results` block for the PR body. It makes or reuses its own venv
(`SSV2_GATE_VENV`, default `.venv-gate` in the repo, gitignored).

```bash
scripts/local-gate.sh --dry-run          # list the steps, run nothing
scripts/local-gate.sh --quick            # venv, pytest, bandit
scripts/local-gate.sh                    # + vitest, validators, README check count
AWS_EMULATOR_BIN=<path>/aws-emulator scripts/local-gate.sh --e2e --out ../results.md
```

- `--e2e` picks a free port itself (never 9797) and runs `scripts/e2e-emulator.sh`
  with `E2E_SERVICES=fast` (override with `E2E_SERVICES`). Afterwards it removes the
  seed and `wafr_report/` files the run made and restores `simulation.log` (see
  "End-to-end scan"). Check `git status` anyway.
- pytest fails on any skip other than the shellcheck tests. The venv gets
  `shellcheck-py`, so those run too.
- Exit code 0 = no step failed. Step logs: `SSV2_GATE_LOG_DIR` (default a new temp dir).

### Pytest (CI: `pytest (3.13)`, `pytest (3.14)`)

```bash
pip install -r requirements.txt pytest==9.2.0
pip install -r usecases/scheduler/src/infra/requirements.txt pyyaml==6.0.4
pip install -r usecases/mcp/mcp_server/requirements.txt   # tests/test_mcp_server.py
env -u AWS_PROFILE SSV2_REQUIRE_IAC_TESTS=1 pytest -q -rs --ignore=tests/emulator
```

- If collection fails with `JSIIError: Cannot use the jsii package cache` (some hosts, for
  example when a parent folder of `$HOME` has another owner), add
  `JSII_RUNTIME_PACKAGE_CACHE=disabled` in front of the `pytest` command.
- Python 3.13 is the minimum (`setup.py` `python_requires`); `scripts/local-gate.sh` refuses
  an older venv.
- Run it on Python 3.13 and on 3.14. 3.14 starts workers with `forkserver` by default;
  `main.py` forces `fork` on Linux (see `tests/test_main_guard.py`).
- `env -u AWS_PROFILE` keeps your own profile from leaking into tests.
- Some tests read old files with `git show <sha>:path`. Use a full clone (`fetch-depth: 0` in CI).
- One file: `pytest -q tests/test_stub_acm.py`.

Stubber tests build a real boto3 client with fake keys and wrap it in
`botocore.stub.Stubber`. See `tests/test_stub_acm.py`. Cover pass, fail, `AccessDenied`
and empty-list cases.

### AWS Emulator tests

Full guide: [../tests/emulator/README.md](../tests/emulator/README.md). The emulator binds to
`127.0.0.1` only and needs no AWS account.

Get the binary (Linux x86_64): do what the `Download and verify the AWS Emulator` step in
[../.github/workflows/e2e-emulator.yml](../.github/workflows/e2e-emulator.yml) does. It
downloads the RPM at `EMULATOR_URL`, checks its GPG signature against the key with
fingerprint `EMULATOR_KEY_FPR`, and only then unpacks it with `rpm2cpio | cpio -idm`. The
binary is `opt/aws-emulator/bin/aws-emulator`. Never skip the signature check. The docker
image route is in `tests/emulator/README.md`.

Pick a free port (default 9297; another session may be using it), then start it:

```bash
PORT=9311
python3 -c "import socket,sys; s=socket.socket(); sys.exit(s.connect_ex(('127.0.0.1',$PORT))==0)" || echo "port busy"
EMULATOR_TELEMETRY=off <path>/aws-emulator -b 127.0.0.1 -p $PORT &
SS_EMULATOR_PORT=$PORT python -m pytest tests/emulator/test_emu_s3_template.py -q
python3 run_check.py --service s3 --check PublicReadAccessBlock --emulator $PORT --resource my-bucket --expect -1
```

Run the test file for your service. The whole `tests/emulator` folder takes more than
5 minutes and is not a CI gate; some of its tests fail on the pinned emulator version.
`run_check.py` exits 1 when the result differs from `--expect`. `--emulator` without a port
means 9297. The emulator writes its CA and endpoint files to
`~/.aws/emulator/<port>/`; stop it by its PID and remove that folder when done.

To run `main.py` or the AWS CLI against it, point every call at the emulator in that shell
(the same block as `scripts/e2e-emulator.sh`):

```bash
E=~/.aws/emulator/$PORT
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN AWS_PROFILE AWS_DEFAULT_PROFILE
export AWS_ENDPOINT_URL=https://127.0.0.1:$PORT AWS_SHARED_CREDENTIALS_FILE=$E/emulator_credentials \
  AWS_CONFIG_FILE=$E/config AWS_CA_BUNDLE=$E/ca.pem AWS_EC2_METADATA_DISABLED=true \
  AWS_DISABLE_HOST_PREFIX_INJECTION=true AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1
aws sts get-caller-identity   # must show account 000000000000
python main.py --regions us-east-1 --services s3,iam,sqs --resume 0
```

Check that `get-caller-identity` shows `000000000000` before you scan: then no call can
reach a real account.

Write a flag -> fix -> re-run test with `assertFlagFixCycle()` (see
`tests/emulator/test_emu_s3_template.py`). Account-wide checks use the `emu_fresh` fixture.

### End-to-end scan (CI: `e2e`)

`scripts/e2e-emulator.sh` seeds services from their `simulation/` folders on the emulator,
runs `main.py`, and checks `output.zip` has an `index.html`.

```bash
# Pick a free port first; the script REUSES any emulator already on that port.
PORT=9311
python3 -c "import socket,sys; s=socket.socket(); sys.exit(s.connect_ex(('127.0.0.1',$PORT))==0)" || echo "port busy"
export TMPDIR=<your scratch dir>
EMU_PORT=$PORT E2E_SERVICES=fast AWS_EMULATOR_BIN=<path>/aws-emulator scripts/e2e-emulator.sh
```

- The script starts the emulator itself from `AWS_EMULATOR_BIN` when none runs on the port.
  Get the binary as in "AWS Emulator tests".
- `E2E_SERVICES`: `full` (default), `fast` (pull requests), or a comma list from `FULL_SERVICES`.
- Logs and `summary.txt` go to `$E2E_LOG_DIR`, default `$TMPDIR/ssv2-e2e-<port>`.
- Run one e2e at a time per clone. Seeds write ID files next to themselves and the scan
  writes `output.zip`, `__fork/` and `adminlte/aws/` in the repo root.
- Before you commit, undo what the run left: `git checkout -- services/ec2/simulation/simulation.log`
  (a tracked file the ec2 seed appends to), then delete the untracked `created_resources_*.txt`,
  `resources.env` and `.last_test_timestamp` files under `services/*/simulation/`, and
  `usecases/wa-summarizer/wafr_report/`. `git status` must show only your change.
- Use the emulator release pinned in `.github/workflows/e2e-emulator.yml` (1.0.1288 or newer).
  botocore 1.44.17 and newer send Athena as rest-json, and emulator 1.0.1016 accepts only
  awsJson; on it the script fails on `SerializationException`.

### Report snapshot (refactor PRs)

A refactor must not change the report. `scripts/report-snapshot.py` turns `output.zip`
(or the `adminlte/` folder) into one stable JSON file: the list of files in the report,
plus `api-full.json` and `api-raw.json` with keys sorted and the parts that change from
run to run replaced (run times, timestamps, the account id, seed name suffixes, emulator
ids and ports). Take one on `main`, one on your branch, and compare:

```bash
git checkout main
AWS_EMULATOR_BIN=<path>/aws-emulator scripts/local-gate.sh --e2e --snapshot ../snap-main.json
git checkout <your-branch>
AWS_EMULATOR_BIN=<path>/aws-emulator scripts/local-gate.sh --e2e --snapshot ../snap-branch.json --out ../results.md
python3 scripts/report-snapshot.py --compare ../snap-main.json ../snap-branch.json
```

- `--compare` prints a unified diff and exits 1 when the snapshots differ, 0 when equal.
- With a snapshot, the scan runs with `--disable-content-enrichment 1` (no web content)
  and `PYTHONHASHSEED=0` (some checks print a set, whose order is otherwise random), and
  an old `__fork/error.txt` is removed first (`main.py` would put it in the report; older
  test runs left one, and `tests/conftest.py` now points pytest at a temp `__fork`).
  `PYTHONHASHSEED=0` only fixes set order; checks should sort in code instead (later PRs).
  Without `--snapshot` (or `E2E_SNAPSHOT` for `scripts/e2e-emulator.sh`) nothing changes,
  so CI time is the same.
- Use the same `E2E_SERVICES` for both runs. Run them one after the other, not in parallel.
- Lists of names and of records are sorted, so a pure order change does not show. A check
  that cuts a list short (`a, b, c ...` or `a, b (+3 more)`) keeps only the size, because
  which names make the cut depends on random seed names. `UnpredictableBucketNames` keeps
  only its status: its message is worked out from the random digits in the seed's names. Text before the list (`3 of 9: `) stays, so a change
  in the real count still shows.
- The CloudTrail threat checks (`cloudtrailThreatPrivilegeEscalation`, `cloudtrailThreatEnumeration`,
  `cloudtrailThreatLlmJacking`) read events until a time budget runs out, so the number read
  changes from run to run (400 vs 450). That count becomes `{SAMPLED}`; the status and the rest
  of the message stay.
- A diff you did not mean is a behaviour change: fix it, or explain it in the PR body.
- Without the emulator: `python3 scripts/report-snapshot.py output.zip --out snap.json`
  on any scan's `output.zip`.

### Simulation on real AWS

`services/<svc>/simulation/create_test_resources.sh` makes real, deliberately insecure
resources. Use a dedicated test account. Always run `cleanup_test_resources.sh` right after.
Prefix resources with `test-` or `ss-test-`. Document cost in the simulation `README.md`.

Rules for seed scripts:

- After you create an IAM role, wait 10-15 seconds (`sleep 15`) before a resource uses it.
  IAM is eventually consistent; the next call fails with an invalid-role error otherwise.
- A seed must work when its resources already exist (a rerun after a failed run): check
  first, or treat "already exists" as success.
- `cleanup_test_resources.sh` removes everything the seed made, IAM roles and policies too.
- The simulation `README.md` lists each resource and the check it should trigger.
- Seeds that run on the emulator (`scripts/e2e-emulator.sh`) take the region from
  `AWS_REGION` (no hard-coded region) and write scratch files under `$SEED_TMPDIR`, not
  `/tmp`. See `services/sns/simulation/create_test_resources.sh` for both.

### Cloudscape UI (CI: `vitest`)

```bash
cd cloudscape-ui && npm ci && npm run test:run && npm run build
```

### Bandit (CI: `bandit`)

```bash
pip install 'bandit[sarif]==1.9.4'
bandit -r . --skip B310 -lll -iii
```

CI fails on high severity with high confidence. Mark a reviewed false positive with
`# nosec B<id>` and a short reason.

### Validators

```bash
python3 scripts/validate_reporter.py                # all reporter files
python3 scripts/validate_frameworks.py              # all framework maps
python3 scripts/validate_frameworks.py --list-unmapped-rules
```

They run in CI when a `reporter.json`, `map.json` or `not_mappable.json` changes.

## CI checks

Required on every pull request: `pytest (3.13)`, `pytest (3.14)`, `vitest`, `bandit`, `e2e`.
Path-triggered: `Validate Reporter Files`, `Validate Framework Mappings`.
Workflows: `.github/workflows/`.

## Pull request rules

- One PR per change, branched from the latest `main`. No stacked PRs.
- Keep the diff to the change. No drive-by reformatting.
- Run `scripts/local-gate.sh --e2e --out ../results.md` on the PR's head commit and paste
  the `Local test results` block into the PR body (see "Local gate").
- Resolve every review thread, bot threads included, before merge.
- Update `CHANGELOG.md` under `## [Unreleased]`, in the right section (Upgrade notes and
  behaviour changes, New checks, Updated checks, Security fixes, Dependencies, CI and
  testing). Short plain lines.
  Link the PR number.
- Public repo: a security fix PR says what changed and why it is safer. No exploit steps,
  payloads or affected customer details. Report vulnerabilities through
  [CONTRIBUTING.md](../CONTRIBUTING.md#security-issue-notifications), never in an issue.
- Never commit scan output, `crossAccounts.json`, credentials or account IDs from real scans.

## Dependencies

- `requirements.txt` pins exact versions (`==`). `boto3` and `botocore` move together and
  never go below 1.44.16, because some checks read fields only newer botocore models have.
  How to bump them is in [RELEASING.md](RELEASING.md#bump-boto3-and-botocore).
- The e2e job installs the pinned botocore, as users do. Athena's move to rest-json
  (botocore 1.44.17) was an emulator gap, fixed by emulator 1.0.1288.
- Pin GitHub Actions by full commit SHA, as the existing workflows do.
- Add a new dependency only when a few lines of code cannot do the job.

## Security defaults

- Escape every AWS value (names, tags, policy text, finding details) before it goes into
  HTML. `services/PageBuilder.py` uses `html.escape` and `escapeFindingValue()`. Tests:
  `tests/test_report_escaping*.py`.
- Build links with `utils.Tools.htmlLink()`. External links get `target='_blank'` and
  `rel='noopener noreferrer nofollow'` (`EXTERNAL_LINK_REL`).
- No `eval`, `exec` or `shell=True`. Pass `subprocess` an argument list.
- Read-only AWS APIs in checks. IaC in `usecases/` follows least privilege; see
  `tests/test_scheduler_stack_iam.py` and `tests/test_cross_account_template.py`.
- Bind any local server to `127.0.0.1`.

## Inclusive language

In code, comments and docs, write allowlist and denylist, primary and replica, main or
leader. Do not use the older non-inclusive terms for these. If an AWS API field uses one,
quote the field name as is and use the inclusive word in your own text.

## Appendix A: prompt templates

Fill the `{...}` parts and give the text to your agent. They work with any coding agent.

### Define checks for a service

```text
You are an AWS best-practice expert. Read AGENTS.md, docs/dev-agents.md and
services/cloudwatch/cloudwatch.reporter.json first.
Define 4-12 checks for {AWS_SERVICE_NAME} across the Well-Architected pillars.
Each check must be answerable with read-only boto3 calls and have a clear pass/fail.
For each check give: name (camelCase), category (S/R/O/P/C), criticality (H/M/L/I),
description, rationale, AWS APIs, pass/fail logic, AWS docs references.
Skip checks that need CloudWatch metrics over time, manual review, or no API.
Output a reporter.json fragment (all required fields, remediation keys included) and save it
to a scratch file outside the repo. Do not change repo files.
```

### Create a new service

```text
Read AGENTS.md, docs/dev-agents.md and docs/DevelopmentGuide.md.
Create service {SERVICE_NAME} from this reporter config: {REPORTER_JSON_CONTENT}
Start with: python3 scripts/CreateService.py -s {SERVICE_NAME}
Follow "Add a new service" and "Add or change a check" in docs/dev-agents.md.
Implement one _check method per reporter key, read-only APIs, pagination, tag filtering,
fail closed on AccessDenied. Add Stubber tests and, if the emulator supports it, an emulator
flag -> fix test. Map each check in a framework or not_mappable.json. Update CHANGELOG.md.
Run the validators and pytest. Leave no scratch files in the repo.
```

### Extend an existing service

```text
Read AGENTS.md and docs/dev-agents.md. Then read services/{SERVICE_NAME}/ in full.
Add these checks: {NEW_REPORTER_JSON_CONTENT}
Skip any check whose name or purpose already exists; list the skipped ones in your reply.
Do not change existing checks or reporter entries. Add only new _check methods, new
reporter entries, tests, framework mappings and a CHANGELOG.md line.
Run the validators and pytest.
```

Sample reporter output for SQS, from the old define template:
`services/sqs/sqs.reporter.json` shows the real, current entries.

## Appendix B: reviewing a service for new checks

A short form of the method used to add checks to Glue, SageMaker and CloudFront.

1. Prepare: collect AWS best-practice docs for the service. List the current checks from
   its `reporter.json`.
2. Gap analysis: mark each best practice as covered, partly covered or not covered.
3. Feasibility: for each gap, name the boto3 calls. Rate easy, moderate, complex or not
   feasible. Not feasible: needs metrics over time, manual judgement, or has no API.
4. Prioritise: tier 1 = high value (security, reliability) and easy. Tier 2 = medium value
   or moderate work. Tier 3 = later.
5. Implement tier 1 with "Add or change a check". One check at a time, test each.
6. Validate: full pytest, the validators, the simulation or emulator run, and a scan.

Keep analysis notes out of `services/`. Put them in the PR description or a scratch folder.
