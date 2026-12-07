# AGENTS.md: scheduled scans in your AWS account

Human guide: [README.md](README.md). Root guide: [../../AGENTS.md](../../AGENTS.md).

## Purpose

Deploy a CDK stack (`ServiceScreenerAutomationStack`) that runs Service Screener on a cron
schedule in AWS Batch on Fargate, stores results in S3, and emails a summary through SNS.

Deploy, image build and redeploy were checked in a real account (us-east-1, commit
`2a21a60`). The scan, the config Lambda, the email and the cleanup were not.
Lines marked `<!-- verify after real deploy -->` are from code only.

## Stop first: VPC Block Public Access

Scans FAIL today in any account or region with VPC Block Public Access (BPA) turned on.
The stack builds a VPC with public subnets only and no NAT gateway. Under BPA the Fargate
task cannot reach ECR, and the Batch job fails with:

```text
ResourceInitializationError: unable to pull secrets or registry auth: ... ECR: GetAuthorizationToken ... dial tcp ...:443: i/o timeout
```

Check before you deploy:

```bash
aws ec2 describe-vpc-block-public-access-options --region "$AWS_REGION" \
  --query 'VpcBlockPublicAccessOptions.InternetGatewayBlockMode' --output text
```

- `off`: go on.
- `block-ingress` or `block-bidirectional`: the stack deploys, but every scan fails. Tell the
  user and stop. Never change BPA settings or add a BPA exclusion yourself; that is a
  security control the account owner set.

## Prerequisites

- An AWS account the user names, and credentials that can create IAM roles, S3, DynamoDB,
  Lambda, Batch, EventBridge Scheduler, SNS, ECR, CodeBuild, Step Functions and a VPC. The
  README lists the actions.
- Python 3.12+, `pip`, Node.js with the AWS CDK CLI (`npm install -g aws-cdk`), AWS CLI v2,
  `git`. CloudShell has all of them except, on some images, Python 3.12: check
  `python3 --version` and install 3.12 if it is older. Docker is not needed.
- A clone of this repo whose `HEAD` commit is on public GitHub. CodeBuild clones that commit.
- A `CDKToolkit` bootstrap stack in the target region, or rights to make one.

## Settings

Read by `cdk deploy` (`service_screener_automation_stack.py`):

| Variable | Required | Default | Notes |
|---|---|---|---|
| `AWS_REGION` | yes | profile region | Set it. CDK used the profile region when only `AWS_DEFAULT_REGION` was set. |
| `BUCKET_NAME` | yes | none | Used as the bucket's construct ID. The real bucket name is generated. |
| `CROSS_ACCOUNT_ROLE_NAMES` | no | `ServiceScreenerAutomationRole,ServiceScreenerAssumeRole,OrganizationAccountAccessRole` | Role names the job may assume. Setting it replaces the list. |
| `SSV2_REF` | no | `git rev-parse HEAD` | Full 40-character SHA to build. |
| `SSV2_REPO` | no | your `origin` if it is GitHub, else `https://github.com/aws-samples/service-screener-v2.git` | Public `https://github.com/<owner>/<repo>` only. |
| `SCREENER_IMAGE` | no | not set | Ready-made image, pinned by digest or fixed tag (`latest` is refused). Skips ECR and CodeBuild. |
| `JSII_RUNTIME_PACKAGE_CACHE` | no | on | Set `disabled` if CDK fails with `Cannot use the jsii package cache`. |

Read by `deploy.sh` (the first schedule config): <!-- verify after real deploy -->

| Variable | Required | Example | Notes |
|---|---|---|---|
| `NAME` | yes | `scheduler-sample` | Config ID, DynamoDB key. |
| `EMAIL_LIST` | yes | `ops@example.com` | Comma list. |
| `SERVICES` | must be set, may be empty | `ec2,rds` | Empty = all services. |
| `REGIONS` | must be set | `ap-southeast-1,us-east-1` or `ALL` | |
| `FREQUENCY` | must be set | `cron(30 0 ? * 1 *)` | EventBridge cron, UTC. Day of week as a number, 1 = Sunday: `deploy.sh` refuses day names such as `SUN`. |
| `CROSSACCOUNTS` | yes (may be empty) | `'{"general": {...}, "accountLists": {...}}'` | Same shape as `crossAccounts.json`. |

`deploy.sh` checks `SERVICES` against `aws service-quotas list-services` codes and
`REGIONS` against `aws ec2 describe-regions`. A Service Screener name with no Service
Quotas code of the same word is refused. Not tested against real Service Quotas codes;
check a refused name with that command.

## Steps

From the repo root, in a venv with `pip install -r requirements.txt` done:

```bash
export AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1
aws sts get-caller-identity --query Account --output text   # confirm with the user
export BUCKET_NAME=screener-results

cd usecases/scheduler/src/infra
pip install -r requirements.txt
(cd ../lambda/ssv2_resultProcesser && pip install -r requirements.txt -t .)
cdk synth > /dev/null
cdk bootstrap                         # only if CDKToolkit is missing in this region
cdk deploy --require-approval never
```

Measured: `cdk deploy` took about 4 minutes (251 s) the first time, 70 resources. The
CodeBuild image build inside it took 48 s. A redeploy at the same commit took 26 s, printed
`(no changes)`, and did not rebuild.

Add the first schedule config: <!-- verify after real deploy -->

```bash
export NAME=scheduler-sample EMAIL_LIST=ops@example.com
export SERVICES=ec2,rds REGIONS=us-east-1 FREQUENCY='cron(1 9 * * ? *)'
export CROSSACCOUNTS=''
bash ./deploy.sh
```

The ConfigUpdater Lambda then creates schedule `ScreenerScheduler-<NAME>` in group
`ScreenerScheduleGroup` and SNS topic `Screener-<NAME>`. Each address in `EMAIL_LIST` gets
an SNS confirmation email. A person must click it; an agent cannot.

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
```

Expect `ENABLED` and your cron, and one topic ARN. <!-- verify after real deploy -->

Run one scan now. The schedule target holds the exact Batch `SubmitJob` request; submit it
by hand. Do this only when BPA is `off`.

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

Poll until `SUCCEEDED`. The job goes `RUNNABLE`, `STARTING`, `RUNNING`. A job that sits in
`STARTING` about 5 minutes and then shows `FAILED` with `ResourceInitializationError` is
the BPA case above.

Find the results: <!-- verify after real deploy -->

```bash
aws cloudformation describe-stack-resources --stack-name $STACK \
  --query "StackResources[?ResourceType=='AWS::S3::Bucket'].[LogicalResourceId,PhysicalResourceId]" --output text
aws s3 ls "s3://<results bucket>/$NAME/" --recursive
```

A finished job writes `<NAME>/<YYYYMMDD>/<account-id>/workItem.xlsx` and
`<NAME>/<YYYYMMDD>/<YYYYMMDD>.output.zip`. The zip upload triggers the result Lambda, which
emails confirmed subscribers.

## Clean up

Ask the user before you delete. The buckets hold scan results.

1. Delete every config item first, so the Lambda removes the schedule and SNS topic it made
   outside the stack: <!-- verify after real deploy -->

```bash
TABLE=$(aws cloudformation describe-stacks --stack-name $STACK \
  --query "Stacks[0].Outputs[?OutputKey=='DynamoDBTableName'].OutputValue" --output text)
aws dynamodb delete-item --table-name "$TABLE" --key "{\"name\": {\"S\": \"$NAME\"}}"
aws sns list-topics --query "Topics[?contains(TopicArn, ':Screener-')]" --output text   # expect nothing
```

2. Note the kept resource names (from `describe-stack-resources`), then delete the stack:

```bash
cd usecases/scheduler/src/infra
cdk destroy --force
```

3. Delete what the stack leaves behind:

| Kept resource | Why | How to remove |
|---|---|---|
| Results S3 bucket (versioned) | `RemovalPolicy.RETAIN` | Delete every object version and delete marker, then `aws s3api delete-bucket` |
| Access log S3 bucket (versioned) | `RemovalPolicy.RETAIN` | Same. Logs can still arrive for a while after a scan |
| DynamoDB config table | `TableV2` default is retain | `aws dynamodb delete-table --table-name "$TABLE"` |
| ECR repository `servicescreenerautomationstack-screenerimagerepo*` | `ecr.Repository` default is retain | `aws ecr delete-repository --repository-name <repo> --force` |
| Lambda log groups `/aws/lambda/ServiceScreenerAutomation-*` (6 seen) | made by Lambda, not by the stack | `aws logs delete-log-group --log-group-name <name>` for each |
| `/aws/batch/job` log group | made by Batch, shared by all Batch jobs in the region | Delete only if nothing else in the region uses Batch |
| SNS topics `Screener-<name>`, schedules | only if a config was not deleted in step 1 | `aws sns delete-topic`, `aws scheduler delete-schedule` |
| `CDKToolkit` stack and its bucket | shared by every CDK app in the account and region | Leave it |

The CodeBuild log group is deleted with the stack (`RemovalPolicy.DESTROY`).

4. Check nothing is left:

```bash
aws cloudformation describe-stacks --stack-name $STACK     # expect "does not exist"
aws resourcegroupstaggingapi get-resources --tag-filters Key=Application,Values=Screener \
  --query 'ResourceTagMappingList[].ResourceARN'          # expect []
```

## Cost

- Test deploy plus one failed job: under $0.02.
- Idle stack: about $0.02 a month (ECR storage). No NAT gateway, no running tasks, DynamoDB
  on demand.
- From the README: about $0.10 a month for one weekly config, $0.42 a month for five.
- Each new image build: under $0.01 measured (48 s on a small CodeBuild instance).
- Kept buckets and log groups cost a little storage until you delete them.

## Safety

- Deploy only to the account and region the user names. Check
  `aws sts get-caller-identity` and `AWS_REGION` first.
- Never change VPC Block Public Access or add exclusions to make scans work.
- The job role has `ReadOnlyAccess`, `s3:PutObject` on the results bucket, `sts:AssumeRole`
  on the `CROSS_ACCOUNT_ROLE_NAMES` roles, `iam:SetSecurityTokenServicePreferences`, and
  create/delete on `ssv2-*` stacks. Keep `CROSS_ACCOUNT_ROLE_NAMES` to the names you use.
- Both buckets block all public access and require TLS. Do not add a bucket policy or
  website hosting that makes results public. The stack has no public endpoint and the task
  security group has no ingress rules.
- The built image's basic ECR scan showed HIGH OS-package CVEs (openssl, util-linux) at the
  tested commit. Check `aws ecr describe-image-scan-findings` before you rely on it.
- Do not put secrets in `CROSSACCOUNTS`. It is stored in plain text in DynamoDB and in the
  Batch job environment.
- `cdk deploy --require-approval never` skips the IAM change prompt. Run `cdk diff` first
  when you update an existing stack.
