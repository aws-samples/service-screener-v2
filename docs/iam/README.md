# IAM permissions for Service Screener

The [README](../../README.md#prerequisites) lists the short version. This page has the details.

## The scan role

You must have an IAM User (or role) with these permissions. They let Service Screener read your settings, not your data (no S3 objects, DynamoDB items, secret values or your parameter values):

- The AWS managed policies [SecurityAudit](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/SecurityAudit.html) and [ViewOnlyAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/ViewOnlyAccess.html)
- One small policy with the read-only calls those two miss: [ServiceScreenerExtraRead.json](ServiceScreenerExtraRead.json). Create it as a customer managed policy (IAM console > Policies > Create policy > JSON, paste the file) and attach it.
- AWSCloudShellFullAccess
- cloudformation:CreateStack
- cloudformation:DeleteStack

A test keeps the policy in step with the code: `python3 scripts/iam_policy_sync.py` lists every AWS call the scanner makes and what allows it.

The extra policy allows `ssm:GetParameter` and `ssm:GetParametersByPath` only on AWS public parameters (`arn:aws:ssm:*::parameter/aws/service/*`), for the ECS agent version, EKS AMI release and Compute Optimizer region checks. It cannot read your own parameters; the ECS secret reference check uses parameter metadata (`ssm:DescribeParameters`) instead.

A few checks need a read that can return data, so this setup leaves it out. Those checks then say `Unable to evaluate` or are skipped, and the rest of the scan runs as normal: `logs:StartQuery` and `logs:GetQueryResults` (Lambda memory size; they read the Lambda `REPORT` log lines), `glue:GetConnections` (Glue connection checks; it can return connection passwords) and `ssm:GetMaintenanceWindowTask` (`ssmNoAutomatedPatching`, for maintenance window tasks registered with invocation parameters; it can return task parameter values). To run those checks, also attach the optional [ServiceScreenerOptionalDataRead.json](ServiceScreenerOptionalDataRead.json). No template attaches it by default.

The old setup, the AWS managed `ReadOnlyAccess` policy, still works and also covers those checks, but it can read data in many services.

(Optional) To write the WAFS results into the AWS Well-Architected Tool (`--others '{"WA": ...}'`), also attach [ServiceScreenerWAToolSync.json](ServiceScreenerWAToolSync.json).

The CloudTrail threat-detection checks read a capped sample of `cloudtrail:LookupEvents` (event name and identity only), bounded to 60 seconds per scan in total.

At scan start, Service Screener checks the identity it runs as. It warns if that identity can do more than the scan needs (for example `AdministratorAccess`, `ReadOnlyAccess` or the root user) or may be missing some of these reads, and adds the IAM findings `scannerRoleOverPermissive` and `scannerRoleMissingPermissions` to the report. It never stops the scan; turn it off with `--skip-role-check 1`.

## Cross-account scans

(Optional) If you need to run cross-account operations, additional permissions are required:

- iam:SetSecurityTokenServicePreferences

## Why CloudFormation Permissions Are Required

Service Screener creates one empty CloudFormation stack during each run (one per account in a cross-account scan). The stack is an audit trail of every Service Screener run in the account. Many runs are done by AWS Partners assessing a customer's account, so the customer can see who ran it and when. This stack:

- **Contains no actual resources** - It's an empty "marker" stack that incurs no cost
- **Provides audit trail** - The CloudTrail `CreateStack` event and the `ssv2-` stack show who ran Service Screener in the account, and when

The stack is created at the start of each run with a unique name (format: `ssv2-xxxxxxxxxxxx`), in the first region you scan (`us-east-1` for `--regions ALL`). The scan leaves it in place. You may delete old `ssv2-` stacks; their CloudTrail events stay, and a deleted stack still shows under "Deleted" stacks in CloudFormation for 90 days. This approach leverages AWS's built-in audit capabilities without requiring additional logging infrastructure.

## Policy files in this folder

| File | What it is |
|---|---|
| [ServiceScreenerExtraRead.json](ServiceScreenerExtraRead.json) | Read-only calls SecurityAudit and ViewOnlyAccess miss. Attach it. |
| [ServiceScreenerOptionalDataRead.json](ServiceScreenerOptionalDataRead.json) | Optional reads that can return data (Lambda memory size, Glue connections, SSM maintenance window task parameters). |
| [ServiceScreenerWAToolSync.json](ServiceScreenerWAToolSync.json) | Optional, for writing results to the Well-Architected Tool. |
| `action-map.json`, `managed-policies.json` | Data for `scripts/iam_policy_sync.py` and its test. |
