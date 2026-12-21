# Sample report

These screenshots come from a scan of the local [AWS Emulator](../../.github/workflows/e2e-emulator.yml), not a real AWS account. Account `000000000000` is the emulator's. The scan covered 47 services with seeded test resources (`scripts/e2e-emulator.sh`, full set), with `--disable-content-enrichment 1`, so the "AWS Best Practices & Security Insights" panel is empty.

| Page | Screenshot |
|---|---|
| Dashboard: findings by pillar and severity | ![Dashboard](../images/sample-overview.png) |
| A service page (Amazon S3): failed checks | ![S3 service page](../images/sample-service.png) |
| A framework page (CIS AWS Foundations): controls and mapped checks | ![CIS framework page](../images/sample-framework.png) |

The HTML report itself is not stored here: the Cloudscape `index.html` from this scan is 5.8 MB, a single self-contained file.

## Make your own sample

No AWS account is needed. With the AWS Emulator binary (fetched and signature-checked as in `.github/workflows/e2e-emulator.yml`):

``` bash
EMU_PORT=<free port> AWS_EMULATOR_BIN=<path to aws-emulator> bash scripts/e2e-emulator.sh
```

Then unzip `output.zip` and open `aws/000000000000/index.html`.

## Legacy sample

An older sample of the previous AdminLTE report (legacy, not the current Cloudscape UI): [legacy AdminLTE sample](https://d3si63niga8mq9.cloudfront.net/961319563195/index.html).
