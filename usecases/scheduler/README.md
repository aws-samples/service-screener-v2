# Screener Scheduler Guide
This use case is meant to help you run Screener automatically at your desired frequency, so that you can have a good view of what has changed since the last run without the need to constantly re-deploy. Below is the setup guide for you to deploy in your AWS environment. 

## Architecture Components
### Components

From left to right
1. DynamoDB: This stores your various configurations for different schedulers. Each configuration consists of environment variables used to run Screener, and the email recipient for the summary email
2. Lambda - ConfigUpdater: This lambda will be triggered using DynamoDB Streams. It updates the EventBridge Scheduler setting, parameters, and SNS topic recipients
3. EventBridge - Scheduler: This is the main component for performing the scheduled event. Based on the Scheduler setting, EventBridge triggers AWS Batch to run Screener
4. AWS Batch: It consists of job definition, job queue and jobs that will create use ECS Fargate to run Screener, and will be shut down after each complete run. For container compute allocation, it will first utilise Spot instances. If not available, then it will fall back on On Demand instances.
5. ECS Fargate: This will be created by AWS Batch to run Screener commands and upload the results to S3.
6. S3 bucket: Stores the output.zip summary and excel findings for each account. Its server access logs go to a second, private bucket (AccessLogBucket) and expire after 90 days; this adds only S3 storage cost for a few small log files per run.
7. EventBridge - Email: Based on S3 event of uploaded *.zip, it will trigger Lambda to process the findings.
8. Lambda - resultProcessor: Identifies high findings and compare with the previous run to identify changes, new findings or what has been resolved.
9. SNS: Sends the summary of findings to the email recipients. 
10. CodeBuild and ECR (deploy time only): `cdk deploy` runs CodeBuild, which builds the scan image from this repository's source at the deployed commit and pushes it to a private ECR repository. AWS Batch pulls the image from there. See [Scan image](#scan-image).

```mermaid
flowchart LR
    subgraph deploy["At cdk deploy"]
        GH["GitHub source<br/>(deployed commit)"] --> CB["CodeBuild<br/>(image build)"] --> ECR["ECR<br/>(private repo)"]
    end

    DDB[("DynamoDB<br/>configs")] -. "Update (Stream)" .-> CU["Lambda<br/>ConfigUpdater"]
    CU -. Update .-> EBS["EventBridge<br/>Scheduler"]
    CU -. Update .-> SNS["SNS<br/>email"]
    EBS --> BATCH["AWS Batch"]
    ECR -- "scan image" --> BATCH
    BATCH --> FG["ECS Fargate<br/>runs Screener"]
    FG --> S3[("S3 bucket<br/>results")]
    S3 -. "access logs" .-> LOG[("S3 bucket<br/>access logs, 90 days")]
    S3 --> EBE["EventBridge<br/>Email"]
    EBE --> RP["Lambda<br/>resultProcessor"]
    RP --> SNS
```

### Costs 
The actual cost incurred will depend on the frequency of execution, the number of configurations, amount of resources and number of accounts you are scanning. You may refer to [cost calculator here](https://calculator.aws/#/estimate?id=bae7c90fbe563768fd4c5d2726f3a8476ed190a0) for exact calculations. Following are some estimates based on different scenarios:

**Default mode (public subnets):**
- Configs: 5, Schedule: Weekly. $0.42/Month or $5/Year. 
- Configs: 1, Schedule: Weekly. $0.1/Month or $1.2/Year
- Configs: 1, Schedule: Monthly. $0.025/Month or $0.3/Year

> [!WARNING]
> **NAT mode (`SSV2_NETWORK=nat`) adds about $36/month of ongoing cost** (us-east-1 prices, 30-day month; other regions can cost more):
> - NAT gateway: about $32/month ($0.045 per hour). It runs 24/7, not only during scans.
> - Public IPv4 address of the NAT gateway: about $3.60/month ($0.005 per hour).
> - Data processing: $0.045 per GB through the NAT gateway. S3 traffic is excluded: it goes through the free S3 gateway endpoint.
>
> NAT mode is only needed if [VPC Block Public Access](https://docs.aws.amazon.com/vpc/latest/userguide/security-vpc-bpa.html) is on. See [Network](#network). The cost calculator link above covers the default mode only; for NAT mode add one NAT gateway and one public IPv4 address to it. Prices: [Amazon VPC pricing](https://aws.amazon.com/vpc/pricing/).

Building the scan image (see [Scan image](#scan-image)) adds about $0.03 per build, and a build only runs when you deploy a new commit. CodeBuild's free tier covers 100 build minutes a month. The image in Amazon ECR adds about $0.02 to $0.10 a month of storage.

## Scan image

`cdk deploy` builds the scan image from this repository's source, so every deploy runs the code you cloned. You do not need Docker.

How it works:
1. The stack creates a private Amazon ECR repository and an AWS CodeBuild project.
2. During `cdk deploy`, CodeBuild clones the public GitHub repository at your commit, builds `docker/Dockerfile`, and pushes the image to ECR. The deploy waits for the build (about 5 minutes the first time).
3. The image tag is the commit SHA, and tags cannot be overwritten. The Batch job runs exactly that tag.
4. A redeploy at the same commit skips the build. A failed build fails the deploy, and CloudFormation keeps the previous image.

To update the scanner later, pull and redeploy:
```
cd service-screener-v2 && git pull
cd usecases/scheduler/src/infra && cdk deploy
```

Optional settings, read by `cdk deploy`:

| Variable | Default | Use |
|---|---|---|
| `SSV2_REF` | `git rev-parse HEAD` of your checkout | Full 40-character commit SHA to build |
| `SSV2_REPO` | your checkout's GitHub `origin`, else `https://github.com/aws-samples/service-screener-v2.git` | Public `https://github.com/<owner>/<repo>` to clone, for example your fork |
| `SCREENER_IMAGE` | not set | A ready-made image (digest or fixed tag). Skips the ECR repository and the build |

CodeBuild clones from public GitHub, so the commit must be pushed there. Local changes you have not pushed are not in the image. No GitHub token or connection is needed.

Security of the build:
- The base image is pinned by digest, and the image runs as a non-root user (uid 10001).
- The ECR repository has immutable tags, scan on push (basic scanning), AES-256 encryption, and keeps the 10 newest images.
- The CodeBuild role can push and pull only this repository. The two Lambda functions that start and watch the build can only call `codebuild:StartBuild` and `codebuild:BatchGetBuilds` on this project.
- Build logs go to a CloudWatch log group kept for 30 days.

The ECR repository is kept when you delete the stack. See [Deleting the stack](#deleting-the-stack).

### Upgrade note: scan image

Older versions ran the published image `yingtingaws/screener-scheduler`, pinned to a 2024-10-14 push that holds code from 2024-09-19. After you pull this version and run `cdk deploy`, the stack builds the image from your checkout, and the next scan runs current code. This adds an ECR repository, a CodeBuild project, two small Lambda functions and a Step Functions state machine (used by CDK to wait for the build) to the stack.

To keep running the old image, set it before `cdk deploy`:
```
export SCREENER_IMAGE="yingtingaws/screener-scheduler@sha256:8c93f4a62f9829f1b739522c4156e561ce28fc035c6bf5dab63f58087435b6f6"
```

### Why CodeBuild

| | A: CDK Docker asset | B: CodeBuild in the stack (chosen) | C: Published image + CI |
|---|---|---|---|
| Extra user setup | Docker running, enough disk | None | None |
| CloudShell | Docker works in some Regions, with little disk space; not in VPC environments | Works | Works |
| Arm laptops (Apple silicon) | Must cross-build for x86_64 | Builds on x86_64 | Not affected |
| Runs current code | Yes, the local checkout | Yes, the pushed commit | Only after a maintainer publishes |
| Cost | Free build; ECR storage | About $0.03 per new commit; ECR storage | Registry costs for the maintainer |
| Security | CDK bootstrap ECR repo (mutable tags) | Own repo: immutable tags, scan on push, scoped roles | Needs registry credentials in CI |
| Reproducible | Asset hash | Commit SHA = tag | Digest, but lags the code |

B needs no local tools beyond what this guide already uses and keeps users on current code. A breaks on machines without Docker or disk space. C leaves users on old code until someone publishes.

## Network

> [!WARNING]
> **Cost:** NAT mode costs about **$36/month** (us-east-1) whatever the scan schedule, because the NAT gateway and its public IPv4 address bill every hour. That is about 85 times the default mode with 5 weekly configs ($0.42/month). Use NAT mode only if VPC Block Public Access needs it. In NAT mode, `cdk synth` and `cdk deploy` stop with this cost until you accept it with `SSV2_CONFIRM_NAT_COST=yes` or `-c confirmNatCost=true`, because `cdk deploy` is what creates the NAT gateway (see [Costs](#costs)).

The scan task must reach Amazon ECR (to pull the image), Amazon S3 and the AWS APIs it scans. Choose how with these variables, read by `cdk deploy`:

| Mode | Set | What the stack creates | Task public IP | Extra cost |
|---|---|---|---|---|
| Public (default) | nothing | VPC with 2 public subnets, no NAT | Yes | None |
| NAT | `SSV2_NETWORK=nat` and `SSV2_CONFIRM_NAT_COST=yes` | VPC with 2 public subnets (for the NAT only), 2 private subnets, 1 NAT gateway, a free S3 gateway endpoint | No | About $32/month for the NAT gateway in us-east-1, plus $0.045 per GB it processes (S3 traffic skips it), plus about $3.60/month for its public IPv4 address |
| Your subnets | `SUBNET_IDS=subnet-a,subnet-b` and `VPC_ID=vpc-...` | No VPC, subnets or NAT; only the task security group in your VPC | No | Whatever your network already costs |

When to use each:
- Public: the account has no [VPC Block Public Access](https://docs.aws.amazon.com/vpc/latest/userguide/security-vpc-bpa.html) (BPA) and allows public IPs on tasks. The security group has no inbound rules.
- NAT: the account turns on VPC BPA in ingress-only mode (`block-ingress`), or tasks must not have public IPs. The cost runs all month, not only during scans. In bidirectional mode (`block-bidirectional`) BPA blocks NAT gateway traffic too, so this mode alone does not work there; use your own subnets whose internet route is allowed (for example through a central egress VPC that is excluded from BPA).
- Your subnets: you already have private subnets with a route to the internet (NAT gateway, Transit Gateway or a central egress VPC). The subnets must be in `VPC_ID`. The stack does not check their routes; if they cannot reach ECR, the job fails as described in [Troubleshooting](#scan-job-fails-with-resourceinitializationerror).

`cdk deploy` stops with an error if `SSV2_NETWORK` is `nat` and the NAT cost is not accepted (`SSV2_CONFIRM_NAT_COST=yes` or `-c confirmNatCost=true`; only these exact values count), if `SSV2_NETWORK` is not `public` or `nat`, if you set both `SSV2_NETWORK` and `SUBNET_IDS`, if `SUBNET_IDS` has no valid `subnet-` IDs, or if `SUBNET_IDS` and `VPC_ID` are not set together.

### Upgrade note: network

Existing stacks keep the default public mode, so `cdk deploy` with no new variables keeps the same VPC, subnets and compute environment. Moving a deployed stack to `SSV2_NETWORK=nat` keeps the VPC and its public subnets, and adds private subnets, the NAT gateway and the endpoint. Moving back (deploy without `SSV2_NETWORK`) removes them and stops the NAT charge. Moving to `SUBNET_IDS` deletes the VPC the stack made (with its NAT gateway, if any). Moving back from `SUBNET_IDS` creates a new VPC with new IDs. Changing `SUBNET_IDS` only moves the compute environment.

Each network change replaces the Batch compute environment and its security group, because AWS Batch cannot move a Fargate compute environment to other subnets in place. The job queue moves to the new one. Run the change when no scan is running.

## Deployment Guide (Recommended to run in Cloudshell)
### Prerequisite - Permission 
1. AWS User Console access
1. cloudshell:FullAccess, 
1. cloudFormation:CreateStack, DeleteStack,
1. dynamoDB:CreateTable, EnableKinesisStreamingDestination, UpdateKinesisStreamingDestination, Describe*, ListStreams
1. s3:CreateBucket, PutLifecycleConfiguration
1. batch:CreateComputeEnvironment, CreateJobQueue, RegisterJobDefinition, UpdateComputeEnvironment, SubmitJob, UpdateJobQueue, CreateSchedulingPolicy, UpdateSchedulingPolicy
1. eventbridge:Create*
1. scheduler:Create*
1. lambda:Create*
1. ecr:CreateRepository, codebuild:CreateProject, states:CreateStateMachine (for the scan image build)


### Prereqsuite - running in your own environment 
Note: All the following is already preinstalled for you in  your Cloudshell environment
1. Python 3.13+ & pip3
1. awscli & awscdk
1. git

Docker is not needed. The scan image is built in AWS CodeBuild (see [Scan image](#scan-image)).

### Cloudshell
The deployment requires 1/ CDK, 2/ git and 3/ aws-cli. Using AWS Cloudshell is the cleanest and easiest way to deploy.
1. Login to AWS Console
1. Access Cloudshell
1. Run the following commands
```
## Perform normal Screener setup
python3 -m venv .
source bin/activate
python3 -m pip install --upgrade pip
rm -rf service-screener-v2
git clone https://github.com/aws-samples/service-screener-v2.git
cd service-screener-v2
pip install -r requirements.txt
```
```
## Set up your environment variables to deploy the infrastructure
export NAME="<insert config name>" 
export EMAIL_LIST="<insert email>"
export SERVICES="<insert services | leave it BLANK to scan all services>" 
export REGIONS="<insert regions | ALL to scan all regions>" 
export FREQUENCY="<insert cron expression>" 
export CROSSACCOUNTS="<ProperCrossAccountsJSON or empty>"
export BUCKET_NAME="<insert name>" 

## Optional, read by cdk deploy
## Role names the scan job may assume in other accounts. Must match the RoleName values in CROSSACCOUNTS.
## Comma separated. Default: ServiceScreenerAutomationRole,ServiceScreenerAssumeRole,OrganizationAccountAccessRole
## Setting it replaces the default list.
# export CROSS_ACCOUNT_ROLE_NAMES="<insert role names>"
## Scan image. Default: built from this checkout's commit in CodeBuild (see "Scan image" above).
## To run a ready-made image instead, pin it by digest or a fixed version tag (latest is refused).
# export SCREENER_IMAGE="<image>@sha256:<digest>"
## Network. Default: public subnets, no NAT. Needed when VPC Block Public Access is on (see "Network" above).
# export SSV2_NETWORK="nat"
## Or run in your own private subnets (no VPC or NAT created):
# export SUBNET_IDS="subnet-aaaa,subnet-bbbb"
# export VPC_ID="vpc-cccc"

### Example
export NAME="scheduler-sample" 
export EMAIL_LIST="scheduler@amazon.com"
export SERVICES="ec2,rds" 
export REGIONS="ap-southeast-1,us-east-1"
export FREQUENCY="cron(1 9 * * ? *)" 
export CROSSACCOUNTS='{"general": {"IncludeThisAccount": true,"RoleName": "OrganizationAccountAccessRole","ExternalId": ""},"accountLists": {"123456789": {}}}'
export BUCKET_NAME="example-scheduler"
export CROSS_ACCOUNT_ROLE_NAMES="OrganizationAccountAccessRole"
```

The scan job can only assume the roles named in `CROSS_ACCOUNT_ROLE_NAMES`, in any account. If you add a config whose `RoleName` is not in that list, add it and run `cdk deploy` again.

### Upgrade note: cross-account role names

Older versions of this stack let the scan job assume any role (`sts:AssumeRole` on `*`). It now assumes only the role names in `CROSS_ACCOUNT_ROLE_NAMES`. The default list is `ServiceScreenerAutomationRole`, `ServiceScreenerAssumeRole` and `OrganizationAccountAccessRole`, so setups that use one of these keep working after `cdk deploy` with no change.

If any `RoleName` in your `CROSSACCOUNTS` is another name, set `CROSS_ACCOUNT_ROLE_NAMES` to every name you use before you redeploy. Otherwise the scan fails at run time, and the Batch job log shows `Cross Account Roles failed`. To allow fewer roles than the default, set `CROSS_ACCOUNT_ROLE_NAMES` to just those names.

Here are some example on FREQUENCY format
```
# Run weekly on every Sunday at 0030 UTC
cron(30 0 ? * SUN *) 

# Run monthly on every 28th of the month at 0500 UTC
cron(0 5 28 * ? *)

# Run daily at 2315 UTC
cron(15 23 * * ? *)
```

```
## Prepare the architecture
## Set both: cdk reads AWS_REGION (it can ignore AWS_DEFAULT_REGION when your
## AWS profile has a region); the aws CLI in deploy.sh reads either.
export AWS_REGION=<YOUR_REGION>
export AWS_DEFAULT_REGION=<YOUR_REGION>
cd usecases/scheduler/src/infra
pip install -r requirements.txt
## cdk synth also pip-installs the result Lambda's requirements (openpyxl) into its package.
## It needs network to PyPI, not Docker.
cdk synth

## If there is a CDK CLI incompatibility error, update your CDK
sudo npm install -g aws-cdk@latest

## NAT mode only (SSV2_NETWORK=nat): cdk synth and cdk deploy stop with the NAT cost
## (about $36/month in us-east-1, see Costs) until you accept it. Accept it with one of:
# export SSV2_CONFIRM_NAT_COST=yes
# cdk deploy -c confirmNatCost=true

## Deploy the architecture
cdk bootstrap
cdk deploy
## cdk deploy will ask if you wish to deploy the changes, type "y" and press "enter"

## After CDK deploy finish, run the following commands to insert the first configuration to dynamodb
chmod +x ./deploy.sh
./deploy.sh
## In NAT mode, deploy.sh prints the NAT cost again as a reminder.
```

After the item has been inserted into DynamoDB, an EventBridge Scheduler and SNS topic will be created. Check the email you exported as environment variable previously and confirm the subscription. This email will receive the updates whenever Service Screener runs.

## Configuration
The configuration setup is to be done in DynamoDB, a table called: <TODO>
- name (string, key): unique configurationId
- frequency (string): cron syntax
- emails (stringset): list of recipients to receive Screener reports
- regions (stringset): valid [list of regions](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.RegionsAndAvailabilityZones.html). e.g: ap-southeast-1 | us-east-1 | ALL
- services (stringset, optional): leave it empty to scan all supported services, else you can refers to [list of valid services here](https://github.com/aws-samples/service-screener-v2/tree/main/services)
- crossAccounts (string, optional): need to upload a valid crossAccounts.json here. You can refers to [this sample](https://github.com/aws-samples/service-screener-v2/blob/main/crossAccounts.sample.json) or [follows this](https://github.com/aws-samples/service-screener-v2/tree/main/usecases/accountsWithinOrganization) to generate the json if the list of accounts are within the same Organization.

## Deleting the stack

First delete every configuration item from the DynamoDB table. Each delete makes the ConfigUpdater Lambda remove that configuration's EventBridge schedule and its `Screener-<name>` SNS topic. Those are not part of the stack, so deleting the stack does not remove them.

Then run `cdk destroy`. It works in every network mode: with `SSV2_NETWORK=nat` still set, you do not need `SSV2_CONFIRM_NAT_COST`, because the NAT cost check only stops `cdk synth`, `cdk deploy` and `cdk diff`. These resources are kept on purpose, so you do not lose scan history by accident. Delete them yourself when you no longer need them:

| Resource | Why it is kept | How to delete |
|---|---|---|
| Results S3 bucket (logical ID starts with your `BUCKET_NAME`) | Holds every scan's `output.zip` and `workItem.xlsx` | Versioned: delete all object versions, then the bucket |
| Access-log S3 bucket (`AccessLogBucket`) | Server access logs of the results bucket (expire after 90 days) | Same as above |
| ECR repository (`ScreenerImageRepo`) | The scan images | `aws ecr delete-repository --force` |
| DynamoDB table (`screener-scheduler`) | Your configurations | `aws dynamodb delete-table` |

Not created by the stack, so also left behind:
- `/aws/lambda/...-BucketNotificationsHandl...` and `/aws/lambda/...-CustomVpcRestrictDefault...`: log groups of two helper functions that CDK adds. They keep logs forever unless you set a retention.
- `/aws/batch/job`: the account's default AWS Batch log group, which Batch creates on the first job if it is missing. Other Batch jobs in the Region may use it; delete it only if nothing else does.
- Stacks deployed before this version: the old `/aws/lambda/ServiceScreenerAutomation...` log groups of the stack's own functions. Since this version, those functions log to log groups owned by the stack (kept 30 days, deleted with the stack).

## Troubleshooting
### CDK Bootstrap Failed
1. Go to CloudFormation console and search for "CDKToolKit", if the account previously has failed deployment on this, you have to remove it first and rerun "CDK bootstrap". 
1. Please make sure the IAM role has the permission to perform `iam:CreateRole` action

### CDK Deploy Failed
1. Make sure your CDK bootstrap `region` is same as the one used for CDK deploy. You can either 1/ export AWS_REGION=<YOUR_REGION> (and AWS_DEFAULT_REGION for the aws CLI), or 2/ cdk deploy --profile <YOUR_PROFILE>
1. `SSM parameter /cdk-bootstrap/hnb659fds/version not found in aws://<account>/<other region>`: cdk used your profile's region, not the one you exported. `AWS_DEFAULT_REGION` alone is not enough; `export AWS_REGION=<YOUR_REGION>` and run `cdk deploy` again.


### Scan image build failed
1. The deploy error names the CodeBuild build and links to its log. You can also open CodeBuild => Build projects => the project starting with `ScreenerImageBuild`.
1. `SSV2_REF must be a full 40-character commit SHA`: run `cdk deploy` from inside your git checkout, or set `SSV2_REF`.
1. `git checkout` fails in the build log: the commit is not on GitHub. Push it, or set `SSV2_REPO` to the repository that has it.
1. `is older than building the scheduler image from source`: `SSV2_REF` points to a commit from before this feature. Use a newer commit, or set `SCREENER_IMAGE`.

### Scan job fails with ResourceInitializationError
The Batch job fails before the container starts, with a reason like:
```
ResourceInitializationError: unable to pull secrets or registry auth: The task cannot pull registry auth from Amazon ECR: There is a connection issue between the task and Amazon ECR. ... dial tcp ...:443: i/o timeout
```
The task cannot reach ECR. In the default public mode this almost always means the account has VPC Block Public Access turned on. Check it:
```
aws ec2 describe-vpc-block-public-access-options --query VpcBlockPublicAccessOptions.InternetGatewayBlockMode
```
`block-ingress` or `block-bidirectional` blocks the task's direct internet route. Do not turn BPA off for this. With `block-ingress`, redeploy with `SSV2_NETWORK=nat` and `SSV2_CONFIRM_NAT_COST=yes` (about $36/month, see [Costs](#costs)). With `block-bidirectional`, NAT gateway traffic is blocked as well, so redeploy with `SUBNET_IDS` and `VPC_ID` for private subnets whose internet route BPA allows (see [Network](#network)). With your own subnets, check their route to a NAT or Transit Gateway.

### Invalid Cron
1. Check logs in cloudwatch in the configUpdater lambda to identify error
1. Make sure your cron is in valid format, you may tap on [this site](https://www.freeformatter.com/cron-expression-generator-quartz.html) to understand better
1. Go to dynamodb and update the *frequency*. The value should consists *cron(YOUR_PATTERN)*, e.g: cron(* * * ? * 1 *)

### Not receiving reporter email
1. Check logs in cloudwatch in the resultProcesser lambda to identify error
1. Next you can go to the S3 Bucket to check if file exists. The key should have the following pattern bucketname/dynamodbKey/YYYYMMDD/AWS_ACCOUNTID/workItem.xlsx ... if files not exists, likely AWS Batch does not run properly due to configuration or permission errros, go to next step
1. Next you can go to AWS Batch to look for any jobs' errors
1. Next you can go to AWS SNS, select topic with prefix, make sure you subscribe to the email notification

### Useful Logs for troubleshooting AWS Batch
1. AWS Batch => Jobs => click on the failed job => Logging. This consists of the container cli output.
1. AWS Batch => Jobs => click on the failed job => JSON. Looks at the values "container" => "environment", make sure values are valid and no typo. Typical typo can be 1/ AWS Region names (wrong e.g: us-east1, ap-south-east-1, apsoutheast-1, ap-north-1a), 2/ typo on services name, 3/ if you are using CrossAccounts, please refers to the sample here.
1. If all failed, please raise a github issue and provide the above 2 informations.

### Author
1. Ying Ting
1. Wanich Keatkajonjumroen
1. KuetTai
