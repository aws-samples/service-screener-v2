# Installing Service Screener by hand

The [README](../README.md#installing-service-screener-v2) installs with one script, `scripts/install.sh`. This page has the same steps by hand, plus troubleshooting.

## Manual install in AWS CloudShell

1. [Log in to your AWS account](https://docs.aws.amazon.com/cloudshell/latest/userguide/getting-started.html#start-session) using the IAM User with sufficient permissions described in the [README](../README.md#prerequisites).
2. Launch [AWS CloudShell](https://docs.aws.amazon.com/cloudshell/latest/userguide/getting-started.html#launch-region-shell) in any region.
3. Service Screener needs Python 3.13 or newer. In the AWS CloudShell terminal, install Python 3.13:
  ``` bash
   sudo yum install python3.13 -y
   ```
4. In the same CloudShell terminal, run this script to install the dependencies:
   ``` bash
   cd /tmp
   python3.13 -m venv .
   source bin/activate
   python3.13 -m pip install --upgrade pip
   rm -rf service-screener-v2
   git clone https://github.com/aws-samples/service-screener-v2.git
   cd service-screener-v2
   pip install -r requirements.txt
   python3.13 scripts/unzip_botocore_lambda_runtime.py
   
   # Build the Cloudscape UI (the report UI; needs Node.js 22.22 or later)
   cd cloudscape-ui
   npm install
   npm run build
   cd ..
   
   alias screener='python3 $(pwd)/main.py'
   ```

   **Note:** The Cloudscape UI build takes approximately 30-60 seconds. AWS CloudShell comes with Node.js pre-installed, but AWS does not publish which version, and the build needs Node.js 22.22 or later. Check it with `node --version`. If it is older, `npm install` stops with an error that says so. Install a newer Node.js with nvm, as in [Node.js is too old](#nodejs-is-too-old) below.

   **Important:** If you skip the Cloudscape UI build step, the scan still works, but `index.html` is the AdminLTE report. To get the Cloudscape UI, complete the build step above. Rebuild it after you update the code.

5. (Recommended for large accounts or long scans) Export static credentials once before the scan. See [CredentialRetrievalError](#credentialretrievalerror-during-a-long-scan) below.

The `screener` alias lasts for this shell only. In a new shell, run `source /tmp/bin/activate` and set the alias again from `/tmp/service-screener-v2`. With this manual install the report is `/tmp/service-screener-v2/output.zip`; the scan prints the path at the end.

## Troubleshooting

### Node.js is too old

`npm install` or `npm run build` stops with `ERROR: Node.js ... is too old for the Cloudscape UI`. Install a newer Node.js with [nvm](https://github.com/nvm-sh/nvm) (it goes in your home folder, so it stays across CloudShell sessions), then run the build step again:
``` bash
curl -o- https://raw.githubusercontent.com/nvm-sh/nvm/v0.41.0/install.sh | bash
source ~/.nvm/nvm.sh
cd /tmp/service-screener-v2/cloudscape-ui
nvm install        # reads .nvmrc
npm install
npm run build
cd ..
```
In a new CloudShell session, run `source ~/.nvm/nvm.sh` before you build again.

`scripts/install.sh` does these steps for you when Node.js is missing or older than 22.22.

### CredentialRetrievalError during a long scan

CloudShell vends credentials through a local proxy that can get overwhelmed under sustained load, causing a scan to fail with `CredentialRetrievalError`. Export static credentials once before running Service Screener to avoid depending on that proxy for the rest of the scan:
``` bash
eval "$(aws configure export-credentials --format env)"
```
**Note:** These exported credentials expire with your CloudShell session token (typically 1-3 hours). If a scan runs longer than that, re-run this command and restart the scan.

### `screener: command not found` or the repo is gone in a new session

CloudShell keeps your home folder between sessions but clears `/tmp`. The `screener` command from `scripts/install.sh` lives in `~/.local/bin` and stays, but if you cloned into `/tmp`, the clone is gone. Clone into your home folder once and run the script; later sessions need only `screener`:
``` bash
git clone https://github.com/aws-samples/service-screener-v2.git ~/service-screener-v2
bash ~/service-screener-v2/scripts/install.sh
```
If `screener` is not found right after the script, run `source ~/.bashrc` (the script prints this when it had to add `~/.local/bin` to your PATH).

### The report is the AdminLTE page, not the Cloudscape UI

The Cloudscape UI was not built, or the build is older than the code. Run `scripts/install.sh` again (without its no-ui option): it downloads the prebuilt UI when the latest release has one for your clone's UI source, and builds it otherwise. Or run the build step from step 4 above.
