# AGENTS.md: WA and FTR summary reports from a scan

Human guide: [README.md](README.md). Script details:
[summarizer_scripts/README.md](summarizer_scripts/README.md). Root guide: [../../AGENTS.md](../../AGENTS.md).

## Purpose

Turn finished scan output into one HTML summary: Well-Architected (`wa`), Well-Architected
with modernization (`wa_mod`), or Foundational Technical Review (`ftr`). Kiro CLI writes the
report from a prompt in `src/prompt/`.

## Prerequisites

- A finished scan. Its `aws/` folder is the input: `adminlte/aws/` in the repo, or the
  `aws/` folder inside an unzipped `output.zip`.
  - `wa` and `wa_mod` need `index.html` and `CPFindings.html` in an account folder.
    Do not scan with `--disable-custom-pages 1`: that skips the Findings page.
  - `ftr` needs `FTR.html` and `api-full.json`. Keep `FTR` in `--frameworks` (it is in the default).
- `kiro-cli` on `PATH`, signed in.
- AWS CLI with working credentials. Each script stops if `aws sts get-caller-identity` fails.
- `jq`, for `ftr` only.

## Steps

```bash
cd usecases/wa-summarizer
./run_summarizer.sh --report wa     --input-dir ../../adminlte/aws --output-dir ./output
./run_summarizer.sh --report wa_mod --input-dir ../../adminlte/aws --output-dir ./output
./run_summarizer.sh --report ftr    --input-dir ../../adminlte/aws --output-dir ./output
```

| Option | Required | Values |
|---|---|---|
| `--report` | yes for non-menu mode | `wa`, `wa_mod`, `ftr` |
| `--input-dir` | yes | the `aws/` folder that holds the account folders |
| `--output-dir` | no | default `usecases/wa-summarizer/output` |

Without `--report`, the script shows a menu. An agent must always pass `--report`.

Each script then runs `kiro-cli chat --model claude-sonnet-4.5 --trust-tools=fs_read @<prompt>`.
That opens a Kiro chat session, so it is not unattended. The model is set for that run
only; your Kiro CLI settings do not change. Only file reads are trusted: Kiro asks before
it writes the report and before each shell command (`jq`, `grep`). A person must answer
those prompts. Some Kiro CLI versions also ask before file reads.

## Verify

```bash
ls -1 ./output/*_summary_report_*.html
```

Expect one new file: `wa_summary_report_<YYYYMMDD_HHMMSS>.html` for `wa` and `wa_mod`, or
`ftr_summary_report_<YYYYMMDD_HHMMSS>.html` for `ftr`. The `ftr` run also writes
`preliminary_ftr_results.json` and `ftr_results.json` there. Open the HTML file locally.

## Clean up

```bash
rm -rf ./output
```

The scripts copy their prompt to `~/.kiro/prompts/summarizer-*-prompt-<timestamp>.md` and
delete it on exit. If a run was killed, remove any leftover file there. No AWS resources are
created.

## Cost

No AWS cost. Kiro CLI usage counts against your Kiro plan.

## Safety

- Scan results go into the prompt, and resource names or tags can hold text that tries to
  steer the model. That is why only `fs_read` is trusted. Read each write and shell command
  Kiro asks to run before you allow it. Do not add `--trust-all-tools` or more trusted tools.
- Run the scripts with read-only AWS credentials, so no allowed command can change the
  account.
- The report quotes resource names and findings. Keep it local. Do not host it publicly.
- Reports can include suggested AWS CLI fixes. Do not run them unless the user asks for
  that exact change.
