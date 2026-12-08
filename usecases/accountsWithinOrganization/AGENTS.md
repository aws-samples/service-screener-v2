# AGENTS.md: scan accounts in an AWS Organization

Human guide: [README.md](README.md). Root guide: [../../AGENTS.md](../../AGENTS.md).
Role and file details: [../crossAccounts/AGENTS.md](../crossAccounts/AGENTS.md).

## Purpose

Build `crossAccounts.json` from the account list of your AWS Organization, then scan
every chosen account in one run.

## Prerequisites

- Service Screener installed (see the root `AGENTS.md`).
- Run from the management account or an Organizations delegated administrator. You need
  `organizations:ListAccounts` and `sts:GetCallerIdentity`.
- A role to assume in each member account. Two options:
  - Recommended: the read-only `ServiceScreenerAssumeRole` from
    [crossAccountRoleCF.yml](../crossAccounts/crossAccountRoleCF.yml), deployed by StackSet (step 1).
  - `OrganizationAccountAccessRole`, which AWS creates in accounts made by Organizations.
    It has administrator rights. Use it only if the user accepts that.

## Steps

### 1. Deploy the read-only role to the organization (optional, recommended)

Needs StackSets trusted access turned on in Organizations. Add `--call-as DELEGATED_ADMIN`
to each command if you run as a delegated administrator.

```bash
export EXEC_ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
export SSV2_EXTERNAL_ID=$(openssl rand -hex 16)
export ROOT_OU=$(aws organizations list-roots --query 'Roots[0].Id' --output text)

aws cloudformation create-stack-set \
  --stack-set-name screener-cross-account-role \
  --template-body file://usecases/crossAccounts/crossAccountRoleCF.yml \
  --capabilities CAPABILITY_NAMED_IAM \
  --permission-model SERVICE_MANAGED \
  --auto-deployment Enabled=true,RetainStacksOnAccountRemoval=false \
  --parameters ParameterKey=ExecAccountNo,ParameterValue="$EXEC_ACCOUNT" \
               ParameterKey=ExternalID,ParameterValue="$SSV2_EXTERNAL_ID"

aws cloudformation create-stack-instances \
  --stack-set-name screener-cross-account-role \
  --deployment-targets OrganizationalUnitIds="$ROOT_OU" \
  --regions us-east-1
```

A service-managed StackSet does not deploy to the management account. That account is
scanned with your own credentials through `IncludeThisAccount`.

### 2. Make `crossAccounts.json`

`scripts/organizationAccountsInit.py` is interactive: it shows a menu and asks for the role
and external ID. A person can run it:

```bash
python scripts/organizationAccountsInit.py
```

An agent should write the same file without prompts. This makes the shape the script makes:
every ACTIVE account except the current one. With the second role option
(`OrganizationAccountAccessRole`), set `ROLE_NAME=OrganizationAccountAccessRole` and leave
`SSV2_EXTERNAL_ID` unset.

```bash
ROLE_NAME=ServiceScreenerAssumeRole python - <<'EOF'
import boto3, json, os
me = boto3.client('sts').get_caller_identity()['Account']
accts = []
for page in boto3.client('organizations').get_paginator('list_accounts').paginate():
    accts += [a['Id'] for a in page['Accounts'] if a['Status'] == 'ACTIVE' and a['Id'] != me]
data = {'general': {'IncludeThisAccount': True,
                    'RoleName': os.environ['ROLE_NAME'],
                    'ExternalId': os.environ.get('SSV2_EXTERNAL_ID', '')},
        'accountLists': {a: {} for a in accts}}
with open('crossAccounts.json', 'w') as f:
    json.dump(data, f, indent=4)
print(len(accts), 'accounts written')
EOF
```

Show the account list to the user and get a yes before you scan. Remove accounts they do
not want.

### 3. Scan

```bash
echo y | python main.py --regions ALL --crossAccounts 1 --resume 0
```

## Verify

```bash
aws cloudformation list-stack-instances --stack-set-name screener-cross-account-role \
  --query 'StackInstances[].[Account,StackInstanceStatus.DetailedStatus]' --output text
```

Every row should say `SUCCEEDED`. In the scan log, each account prints
`[✔] <account-id>, assume_role passed`. `adminlte/aws/` then has one folder per account.

## Clean up

```bash
rm -f crossAccounts.json
export ROOT_OU=$(aws organizations list-roots --query 'Roots[0].Id' --output text)
aws cloudformation delete-stack-instances --stack-set-name screener-cross-account-role \
  --deployment-targets OrganizationalUnitIds="$ROOT_OU" --regions us-east-1 --no-retain-stacks
# Wait until list-stack-instances returns nothing, then:
aws cloudformation delete-stack-set --stack-set-name screener-cross-account-role
```

Nothing is retained: each stack holds only the IAM role.

## Cost

No charge for IAM, STS, StackSets or Organizations calls. A scan of many accounts and all
regions takes longer, not more money. Run it where long jobs are fine, such as CloudShell
with exported credentials (see the root README) or the [scheduler](../scheduler/AGENTS.md).

## Safety

- Organization-wide reach: confirm the account list and the role with the user first.
- Prefer the read-only role over `OrganizationAccountAccessRole`.
- Keep the external ID and `crossAccounts.json` out of git and out of shared logs.
