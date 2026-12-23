# AGENTS.md: scheduled scans in your AWS account

Human guide: [README.md](README.md). Root guide: [../../AGENTS.md](../../AGENTS.md).

## Purpose

Deploy a CDK stack (`ServiceScreenerAutomationStack`) that runs Service Screener on a cron
schedule in AWS Batch on Fargate, stores results in S3, and emails a summary through SNS.

What was run in a real account (us-east-1, VPC Block Public Access `block-ingress`):

- Deploy, CodeBuild image build and a no-change redeploy (commit `2a21a60`).
- In NAT mode (the code merged in #87): a scan, the DynamoDB -> ConfigUpdater ->
  Scheduler -> Batch -> S3 -> resultProcessor -> SNS email flow, two configs at once, and
  config delete. A move to `SUBNET_IDS` and back to the default mode.

Not run in a real account: `deploy.sh` (the tests put DynamoDB items directly; `deploy.sh`
was run on the AWS Emulator), a successful scan in `SUBNET_IDS` mode, and `cdk destroy`.

## Stop first: pick the network mode

The scan task must reach Amazon ECR, Amazon S3 and the AWS APIs it scans. The default mode
gives the task a public IP in public subnets. VPC Block Public Access (BPA) blocks that, and
every scan fails. Check BPA before you deploy:

```bash
aws ec2 describe-vpc-block-public-access-options --region "$AWS_REGION" \
  --query 'VpcBlockPublicAccessOptions.InternetGatewayBlockMode' --output text
```

| BPA mode | Network mode | Set before `cdk deploy` |
|---|---|---|
| `off` | Public (default) | nothing |
| `block-ingress` | NAT | `SSV2_NETWORK=nat` and `SSV2_CONFIRM_NAT_COST=yes` |
| `block-bidirectional` | Your subnets | `SUBNET_IDS=subnet-a,subnet-b` and `VPC_ID=vpc-...` |

- NAT mode: the stack adds 2 private subnets, 1 NAT gateway and a free S3 gateway endpoint.
  The task gets no public IP. The NAT gateway costs about $36 a month all month (see Cost).
  Ask the user before you turn it on. With `SSV2_NETWORK=nat`, `cdk synth` and
  `cdk deploy` stop with an error that states the cost, until
  `SSV2_CONFIRM_NAT_COST=yes` is set or `-c confirmNatCost=true` is passed (`cdk destroy`
  does not need it). Set that only
  after the user said yes to the cost. `deploy.sh` runs after `cdk deploy` has made the NAT
  gateway, so it only prints the cost as a reminder.
- `block-bidirectional` blocks NAT gateway traffic too, so NAT mode fails there. Use your
  own private subnets whose internet route BPA allows, for example through a central egress
  VPC that is excluded from BPA. The stack makes no VPC, subnets or NAT in this mode, only
  the task security group in `VPC_ID`. The subnets must be in `VPC_ID`. The stack does not
  check their routes. If the user has no such subnets, tell them and stop.
- `cdk deploy` stops with a `ValueError` if `SSV2_NETWORK` is not `public` or `nat`, if
  both `SSV2_NETWORK` and `SUBNET_IDS` are set, if a `SUBNET_IDS` entry is not a
  `subnet-` ID, or if `SUBNET_IDS` and `VPC_ID` are not set together.
- Never change BPA settings or add a BPA exclusion yourself. That is a security control the
  account owner set.

A wrong mode shows up only when a job runs. The Batch job sits in `STARTING` about 5
minutes and then fails with:

```text
ResourceInitializationError: unable to pull secrets or registry auth: ... ECR: GetAuthorizationToken ... dial tcp ...:443: i/o timeout
```

Fix it by redeploying with the mode from the table. In `SUBNET_IDS` mode, the same error
means the subnets have no route to ECR.

Changing the mode of a deployed stack replaces the Batch compute environment and its
security group; the job queue moves to the new one. Do it when no scan is running.
Moving to `SUBNET_IDS` deletes the VPC the stack made (and its NAT gateway). Moving back
creates a new VPC with new IDs. Moving from NAT back to the default deletes the NAT gateway
and stops its charge.

## Prerequisites

- An AWS account the user names, and credentials that can create IAM roles, S3, DynamoDB,
  Lambda, Batch, EventBridge Scheduler, SNS, ECR, CodeBuild, Step Functions and a VPC. The
  README lists the actions.
- Python 3.13+, `pip`, Node.js with the AWS CDK CLI (`npm install -g aws-cdk`), AWS CLI v2,
  `git`. CloudShell has all of them except, on some images, Python 3.13: check
  `python3 --version` and install 3.13 (`sudo yum install -y python3.13`) if it is older. Docker is not needed.
- A clone of this repo whose `HEAD` commit is on public GitHub. CodeBuild clones that commit.
- A `CDKToolkit` bootstrap stack in the target region, or rights to make one.

## Settings

Read by `cdk deploy` (`service_screener_automation_stack.py`):

| Variable | Required | Default | Notes |
|---|---|---|---|
| `AWS_REGION` | yes | profile region | Set it. With only `AWS_DEFAULT_REGION` set, CDK used the profile's region and failed with `SSM parameter /cdk-bootstrap/hnb659fds/version not found in aws://<account>/<other region>`. |
| `BUCKET_NAME` | yes | none | Used as the bucket's construct ID. The real bucket name is generated. |
| `SSV2_NETWORK` | no | `public` | `public` or `nat`. See "Stop first". |
| `SSV2_CONFIRM_NAT_COST` | with `SSV2_NETWORK=nat` | not set | `yes` accepts the NAT cost (about $36/month); only `yes` counts. Same as `cdk deploy -c confirmNatCost=true`. Without either, NAT mode synth stops. |
| `SUBNET_IDS` | no | not set | Comma list of `subnet-` IDs. Needs `VPC_ID`. Not with `SSV2_NETWORK`. |
| `VPC_ID` | with `SUBNET_IDS` | not set | The VPC that holds `SUBNET_IDS`. |
| `CROSS_ACCOUNT_ROLE_NAMES` | no | `ServiceScreenerAutomationRole,ServiceScreenerAssumeRole,OrganizationAccountAccessRole` | Role names the job may assume. Setting it replaces the list. |
| `SSV2_REF` | no | `git rev-parse HEAD` | Full 40-character SHA to build. |
| `SSV2_REPO` | no | your `origin` if it is GitHub, else `https://github.com/aws-samples/service-screener-v2.git` | Public `https://github.com/<owner>/<repo>` only. |
| `SCREENER_IMAGE` | no | not set | Ready-made image, pinned by digest or fixed tag (`latest` is refused). Skips ECR and CodeBuild. |
| `JSII_RUNTIME_PACKAGE_CACHE` | no | on | Set `disabled` if CDK fails with `Cannot use the jsii package cache`. |

Read by `src/infra/deploy.sh` (the first schedule config):

| Variable | Required | Example | Notes |
|---|---|---|---|
| `NAME` | yes | `scheduler-sample` | Config ID, DynamoDB key. |
| `EMAIL_LIST` | yes | `ops@example.com` | Comma list. Trimmed and de-duplicated (see below). |
| `SERVICES` | must be set, may be empty | `ec2,rds` | Empty = all services. Trimmed and de-duplicated. |
| `REGIONS` | must be set, may be empty | `ap-southeast-1,us-east-1` or `ALL` | Empty = `ALL`. Trimmed and de-duplicated. |
| `FREQUENCY` | must be set | `cron(30 0 ? * 1 *)` | EventBridge cron, UTC. Day of week as a number, 1 = Sunday: `deploy.sh` refuses day names such as `SUN`. |
| `CROSSACCOUNTS` | yes (may be empty) | `'{"general": {...}, "accountLists": {...}}'` | Same shape as `crossAccounts.json`. |

`deploy.sh` checks `SERVICES` against the screener's own list, the `--services` default in
`utils/ArguParser.py` (read with `python3` at run time, so it follows that file), and
`REGIONS` against `aws ec2 describe-regions`, as exact text: `us-east-1.*` or `e.2` is
refused, not read as a pattern. Service Quotas codes are not used (`cognito`, `emr`,
`efs`, `stepfunctions` and others have different codes there). If `describe-regions` fails
(for example AccessDenied), `deploy.sh` says it could not list regions.

`EMAIL_LIST` may be empty; otherwise each entry must look like `name@domain.tld`
(letters, digits and `._%+-` before the `@`). The DynamoDB item is built with Python
`json.dumps`, so a quote or backslash in `NAME` or `CROSSACCOUNTS` is stored as typed.

`deploy.sh` trims spaces around each entry of `EMAIL_LIST`, `SERVICES` and `REGIONS`,
drops empty entries, and drops repeats, keeping first-seen order:
`REGIONS="ap-southeast-1, us-east-1,ap-southeast-1,"` stores `ap-southeast-1,us-east-1`.
Repeats matter because a DynamoDB string set refuses duplicates, so `put-item` would fail.
ConfigUpdater trims and de-duplicates the stored sets again (and sorts them), so items
written before this or by hand also give the job a clean `--regions` / `--services`.

## Steps

From the repo root, in a venv with `pip install -r requirements.txt` done:

```bash
export AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1
aws sts get-caller-identity --query Account --output text   # confirm with the user
export BUCKET_NAME=screener-results
# export SSV2_NETWORK=nat                                   # only per "Stop first"
# export SSV2_CONFIRM_NAT_COST=yes                          # with nat, only after the user said yes to ~$36/month

cd usecases/scheduler/src/infra
pip install -r requirements.txt
cdk synth > /dev/null
cdk bootstrap                         # only if CDKToolkit is missing in this region
cdk deploy --require-approval never
```

`cdk synth` runs `pip` from the venv to put `ssv2_resultProcesser/requirements.txt`
(openpyxl) into that Lambda's package. It needs network to PyPI, not Docker. If that `pip`
fails, CDK tries Docker instead, and without Docker the synth stops with the pip error.

Running the repo's tests writes `__pycache__` into the Lambda folders. That changes the
asset hash, so `cdk diff` shows Lambda updates you did not make. Delete those folders first.

Measured (us-east-1):

| Deploy | Time |
|---|---|
| First deploy, default mode (70 resources, CodeBuild 48 s inside it) | 251 s |
| Redeploy at the same commit: `(no changes)`, no rebuild | 26 s |
| Default -> NAT | 136 to 165 s |
| NAT -> default (NAT gateway deleted) | 97 s |
| Default deploy at a new commit (new image build) | 166 s |

Add the first schedule config:

```bash
export NAME=scheduler-sample EMAIL_LIST=ops@example.com
export SERVICES=ec2,rds REGIONS=us-east-1 FREQUENCY='cron(1 9 * * ? *)'
export CROSSACCOUNTS=''
bash ./deploy.sh
```

It prints `Initial item inserted successfully`. The ConfigUpdater Lambda then creates
schedule `ScreenerScheduler-<NAME>` in group `ScreenerScheduleGroup` and SNS topic
`Screener-<NAME>`, and the job gets `PARAMS=--regions us-east-1 --services ec2,rds` (list
order can change: DynamoDB stores the lists as sets). Each
address in `EMAIL_LIST` gets an SNS confirmation email. A person must click it; an agent
cannot.

To change a config later, edit its DynamoDB item. To add one, put an item with a new `name`.

## Verify

```bash
STACK=ServiceScreenerAutomationStack
aws cloudformation describe-stacks --stack-name $STACK \
  --query 'Stacks[0].[StackStatus,Outputs[].[OutputKey,OutputValue]]' --output text
```

Expect `CREATE_COMPLETE` (or `UPDATE_COMPLETE`), `DynamoDBTableName`, and `ScreenerImage`
in the form `<account>.dkr.ecr.<region>.amazonaws.com/servicescreenerautomationstack-screenerimagerepo<id>:<SSV2_REF>`.

```bash
aws scheduler get-schedule --group-name ScreenerScheduleGroup --name ScreenerScheduler-$NAME \
  --query '[State,ScheduleExpression]' --output text
aws sns list-topics --query "Topics[?contains(TopicArn, ':Screener-$NAME')]" --output text
aws sns list-subscriptions-by-topic --topic-arn <topic arn> \
  --query 'Subscriptions[].[Endpoint,SubscriptionArn]' --output text
```

Expect `ENABLED` and your cron, one topic ARN, and each email with `PendingConfirmation`
until the person confirms it.

Run one scan now. The schedule target holds the exact Batch `SubmitJob` request; submit it
by hand. Do this only when the network mode fits BPA (see "Stop first").

```bash
aws scheduler get-schedule --group-name ScreenerScheduleGroup --name ScreenerScheduler-$NAME \
  --query Target.Input --output text > job-in.json
python3 - <<'EOF'
import json
j = json.load(open('job-in.json'))
env = [{'name': e['Name'], 'value': e['Value']} for e in j['ContainerOverrides']['Environment']]
json.dump({'jobName': j['JobName'], 'jobQueue': j['JobQueue'], 'jobDefinition': j['JobDefinition'],
           'containerOverrides': {'environment': env}}, open('job.json', 'w'))
EOF
JOB=$(aws batch submit-job --cli-input-json file://job.json --query jobId --output text)
aws batch describe-jobs --jobs "$JOB" --query 'jobs[0].[status,statusReason]' --output text
rm -f job-in.json job.json
```

Poll until `SUCCEEDED`. The job goes `RUNNABLE`, `STARTING`, `RUNNING`. Measured for a
3-service, 1-region scan: about 3 minutes from submit to `SUCCEEDED`, of which the scan
itself took 30 to 51 s. A job that sits in `STARTING` about 5 minutes and then shows
`FAILED` with `ResourceInitializationError` is the network case in "Stop first".

Find the results:

```bash
aws cloudformation describe-stack-resources --stack-name $STACK \
  --query "StackResources[?ResourceType=='AWS::S3::Bucket'].[LogicalResourceId,PhysicalResourceId]" --output text
aws s3 ls "s3://<results bucket>/$NAME/" --recursive
```

A finished job writes `<NAME>/<YYYYMMDD>/<account-id>/workItem.xlsx` and
`<NAME>/<YYYYMMDD>/<YYYYMMDD>.output.zip`. The zip upload triggers the result Lambda, which
emails confirmed subscribers. Its logs are in the stack-owned log group
`ServiceScreenerAutomationStack-ScreenerResultsProcessorLogs*`.

## Clean up

Ask the user before you delete. The buckets hold scan results.

1. Delete every config item first, so the Lambda removes the schedule and SNS topic it made
   outside the stack. It matches the topic by exact name, so deleting `a` leaves `ab`.

```bash
TABLE=$(aws cloudformation describe-stacks --stack-name $STACK \
  --query "Stacks[0].Outputs[?OutputKey=='DynamoDBTableName'].OutputValue" --output text)
aws dynamodb delete-item --table-name "$TABLE" --key "{\"name\": {\"S\": \"$NAME\"}}"
aws scheduler list-schedules --group-name ScreenerScheduleGroup --query 'Schedules[].Name' --output text   # expect nothing
aws sns list-topics --query "Topics[?contains(TopicArn, ':Screener-')]" --output text                      # expect nothing
```

   If the schedule was already gone, the Lambda stops before it deletes the topic. Delete a
   leftover topic with `aws sns delete-topic --topic-arn <arn>`.

2. Note the kept resource names (from `describe-stack-resources`), then delete the stack:

```bash
cd usecases/scheduler/src/infra
cdk destroy --force
```

   `cdk destroy` synthesizes the app first, so keep `BUCKET_NAME` set and the network
   variables valid (for example, `VPC_ID` alone fails). The NAT cost confirmation is not
   needed: with `SSV2_NETWORK=nat` and no `SSV2_CONFIRM_NAT_COST`, `cdk destroy` still runs,
   because the cost gate is an error annotation that only synth, deploy and diff check.
   The NAT gateway, its Elastic IP and
   the VPC are part of the stack and go with it. `cdk destroy` has not been run in a real
   account yet, so always check step 4.

3. Delete what the stack leaves behind:

| Kept resource | Why | How to remove |
|---|---|---|
| Results S3 bucket (versioned) | `RemovalPolicy.RETAIN` | Delete every object version and delete marker, then `aws s3api delete-bucket` |
| Access log S3 bucket (versioned) | `RemovalPolicy.RETAIN` | Same. Logs can still arrive for a while after a scan |
| DynamoDB config table | `TableV2` default is retain | `aws dynamodb delete-table --table-name "$TABLE"` |
| ECR repository `servicescreenerautomationstack-screenerimagerepo*` | `ecr.Repository` default is retain | `aws ecr delete-repository --repository-name <repo> --force` |
| Log groups `/aws/lambda/ServiceScreenerAutomation-BucketNotificationsHandl*` and `-CustomVpcRestrictDefault*` | helper functions CDK adds; made by Lambda, not by the stack | `aws logs delete-log-group --log-group-name <name>` for each |
| Older `/aws/lambda/ServiceScreenerAutomation-*` log groups | stacks deployed before #87; the stack's own functions now log to stack-owned groups | Same |
| `/aws/batch/job` log group | made by Batch, shared by all Batch jobs in the region | Delete only if nothing else in the region uses Batch |
| Empty `ssv2-<id>` CloudFormation stacks | each scan makes one marker stack in the first region of its `--regions` (see the root `AGENTS.md`) | `aws cloudformation delete-stack --stack-name ssv2-<id>` |
| SNS topics `Screener-<name>`, schedules | only if a config was not deleted in step 1 | `aws sns delete-topic`, `aws scheduler delete-schedule` |
| `CDKToolkit` stack and its bucket | shared by every CDK app in the account and region | Leave it |

The stack's own log groups (5 Lambda groups and the CodeBuild group, 30-day retention) are
deleted with the stack (`RemovalPolicy.DESTROY`).

4. Check nothing is left:

```bash
aws cloudformation describe-stacks --stack-name $STACK     # expect "does not exist"
aws resourcegroupstaggingapi get-resources --tag-filters Key=Application,Values=Screener \
  --query 'ResourceTagMappingList[].ResourceARN'          # expect []
aws ec2 describe-nat-gateways --filter Name=state,Values=pending,available \
  --query 'NatGateways[].NatGatewayId'                     # expect [] (NAT mode)
```

## Cost

- Default and `SUBNET_IDS` modes, idle: about $0.02 a month (ECR storage). No running
  tasks, DynamoDB on demand.
- NAT mode adds about $36 a month, from the README (us-east-1, 30-day month): about $32 a
  month for the NAT gateway ($0.045 an hour), plus $0.045 per GB it processes (S3 traffic
  skips it through the endpoint), plus about $3.60 a month for its public IPv4 address
  ($0.005 an hour). It runs all month, not only during scans. That is about 85 times the
  default mode with five weekly configs. In NAT mode `cdk synth`/`cdk deploy` stop until the
  cost is accepted, then print a `ssv2:natCost` warning. Measured:
  two NAT test runs of about 19 minutes each cost about $0.05 in total.
- From the README: about $0.10 a month for one weekly config, $0.42 a month for five
  (default mode).
- Each new image build: under $0.01 measured (48 to 81 s on a small CodeBuild instance).
- Test deploy plus one failed job: under $0.02.
- Kept buckets and log groups cost a little storage until you delete them.

## Safety

- Deploy only to the account and region the user names. Check
  `aws sts get-caller-identity` and `AWS_REGION` first.
- Never change VPC Block Public Access or add exclusions to make scans work. Pick the
  network mode instead.
- The job role has `SecurityAudit`, `ViewOnlyAccess`, a managed policy from
  `docs/iam/ServiceScreenerExtraRead.json`, `s3:PutObject` on the results bucket, `sts:AssumeRole`
  on the `CROSS_ACCOUNT_ROLE_NAMES` roles, `iam:SetSecurityTokenServicePreferences`, and
  create/delete on `ssv2-*` stacks. Keep `CROSS_ACCOUNT_ROLE_NAMES` to the names you use.
- Both buckets block all public access and require TLS. Do not add a bucket policy or
  website hosting that makes results public. The stack has no public endpoint, and the task
  security group has no ingress rules in any network mode. In NAT and `SUBNET_IDS` modes the
  task has no public IP. The NAT-mode S3 endpoint keeps its default allow-all policy: the
  scan reads every bucket, so do not narrow it.
- The image runs `apt-get upgrade` on its digest-pinned base. A build at the #87 commit
  still showed 4 HIGH OS CVEs (util-linux, no Debian fix yet). Check
  `aws ecr describe-image-scan-findings` before you rely on it.
- Do not put secrets in `CROSSACCOUNTS`. It is stored in plain text in DynamoDB and in the
  Batch job environment.
- `cdk deploy --require-approval never` skips the IAM change prompt. Run `cdk diff` first
  when you update an existing stack.
