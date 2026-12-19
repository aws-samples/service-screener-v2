# AGENTS.md: scan many accounts with cross-account roles

Human guide: [README.md](README.md). Root guide: [../../AGENTS.md](../../AGENTS.md).

## Purpose

Scan several AWS accounts in one run. Service Screener assumes a read-only role in each
target account and builds one report with an account picker.

## Prerequisites

- Service Screener installed (see the root `AGENTS.md`).
- The scanner account ("exec account") identity can call `sts:AssumeRole` and
  `iam:SetSecurityTokenServicePreferences`.
- In each target account: rights to create one IAM role through CloudFormation
  (`CAPABILITY_NAMED_IAM`).
- An external ID: 16 or more letters or digits. Make one with `openssl rand -hex 16`.

## Steps

### 1. Create the role in each target account

The template [crossAccountRoleCF.yml](crossAccountRoleCF.yml) makes one role with the
AWS managed `SecurityAudit` and `ViewOnlyAccess` policies, a customer managed policy with
the reads those miss (same as `docs/iam/ServiceScreenerExtraRead.json`), plus
`cloudformation:CreateStack`/`DeleteStack` on `ssv2-*` stacks.
It trusts only the exec account, and only with the external ID.

| Parameter | Required | Default | Rule |
|---|---|---|---|
| `ExecAccountNo` | yes | none | 12 digits: the account you run the scan from |
| `ExternalID` | yes | none | `[a-zA-Z0-9]+`, at least 16 characters, not echoed |
| `RoleName` | no | `ServiceScreenerAssumeRole` | IAM role name |

Run this with credentials for the TARGET account. IAM is global, so the region only picks
where the stack lives.

```bash
export EXEC_ACCOUNT=111122223333          # scanner account
export SSV2_EXTERNAL_ID=$(openssl rand -hex 16)
aws cloudformation deploy \
  --region us-east-1 \
  --stack-name screener-cross-account-role \
  --template-file usecases/crossAccounts/crossAccountRoleCF.yml \
  --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides ExecAccountNo="$EXEC_ACCOUNT" ExternalID="$SSV2_EXTERNAL_ID" \
      RoleName=ServiceScreenerAssumeRole
```

Do not name this stack `ssv2-<something>`: the role may delete `ssv2-*` stacks.

For many accounts in an AWS Organization, use a StackSet. See
[../accountsWithinOrganization/AGENTS.md](../accountsWithinOrganization/AGENTS.md).

### 2. Write `crossAccounts.json` in the repo root

The file name and place are fixed (`utils/CrossAccountsValidator.py` reads
`<repo root>/crossAccounts.json`). Shape, from
[docs/crossAccounts.sample.json](../../docs/crossAccounts.sample.json):

```json
{
  "general": {
    "IncludeThisAccount": true,
    "RoleName": "ServiceScreenerAssumeRole",
    "ExternalId": "<the external id>"
  },
  "accountLists": {
    "222233334444": {},
    "555566667777": {"RoleName": "MyReadOnlyRole", "ExternalId": "<other id>"}
  }
}
```

- `general` values apply to every account. A key under one account overrides them.
- `IncludeThisAccount: true` also scans the exec account.
- `RoleName` defaults to `ServiceScreenerAssumeRole`, the template default, when neither
  `general` nor the account sets it (`DEFAULT_ROLENAME` in `utils/CrossAccountsValidator.py`).
  Set it anyway when you used another `RoleName` in step 1.
- An empty value (`""`) under an account drops that key for the account, even when
  `general` sets it. `"ExternalId": ""` sends no external ID; `"RoleName": ""` uses the
  default role name.
- The sample's `ExternalId` values are 32-character placeholders. Use the ID from step 1.

### 3. Scan

```bash
python main.py --regions us-east-1 --crossAccounts 1 --resume 0
# All regions:
echo y | python main.py --regions ALL --crossAccounts 1 --resume 0
```

## Verify

Before the scan, check each role from the exec account:

```bash
aws sts assume-role --role-arn arn:aws:iam::222233334444:role/ServiceScreenerAssumeRole \
  --role-session-name ssv2-check --external-id "$SSV2_EXTERNAL_ID" \
  --query 'AssumedRoleUser.Arn' --output text
```

Expect `arn:aws:sts::222233334444:assumed-role/ServiceScreenerAssumeRole/ssv2-check`.

During the scan, the log shows one line per account: `[✔] 222233334444, assume_role passed`.
After it, `adminlte/aws/` has one folder per account ID, and `output.zip` exists.
On failure the log shows `Cross Account Roles failed` and the scan stops. The exit code is
still 0, so check the log for that line instead of `$?`.

## Clean up

```bash
rm -f crossAccounts.json
# In each target account:
aws cloudformation delete-stack --region us-east-1 --stack-name screener-cross-account-role
aws cloudformation wait stack-delete-complete --region us-east-1 --stack-name screener-cross-account-role
```

The stack holds only the IAM role, so nothing is retained after the delete.

## Cost

No charge. IAM roles, STS calls and empty CloudFormation stacks are free.

## Safety

- The role reads settings only (`SecurityAudit`, `ViewOnlyAccess` and the extra-read
  policy, no data reads) apart from `ssv2-*` stack create and delete.
- Keep the external ID out of git and out of chat logs. `crossAccounts.json` is in
  `.gitignore`; check `git status` anyway.
- On a failed assume, the tool prints the request, which includes the external ID, to the
  console and to `logs/ssv2-<timestamp>.log`. Do not share that log.
- Do not use `OrganizationAccountAccessRole` for scans if you can avoid it: it has
  administrator rights. A read-only role is enough.
- Confirm the list of account IDs with the user before you scan.
