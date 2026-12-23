#!/usr/bin/env python3
"""Stable snapshot of a scan report, to prove a refactor did not change it.

    python3 scripts/report-snapshot.py output.zip --out before.json
    python3 scripts/report-snapshot.py adminlte --out after.json
    python3 scripts/report-snapshot.py --compare before.json after.json

SOURCE is output.zip or the folder it is made from (adminlte/). The snapshot
holds the list of files in the report and, for each aws/<account>/ folder,
api-full.json and api-raw.json after normalise():

- keys are sorted; run times and clock readings (VOLATILE_KEYS) become {VOLATILE};
- the account id becomes {ACCOUNT0}; timestamps, the time-based and random name
  suffixes the seeds use, and the ids the emulator makes become placeholders (SCRUBS);
- a few checks keep their status but lose the part of the message that follows a
  random name or a time-budgeted sample size (FROM_NAME: S3 bucket name
  predictability, the event count of the CloudTrail threat checks);
- lists of strings or of records are sorted, and so are ", " lists inside a
  string that hold a placeholder (their order follows the random names).

Placeholders use {braces}, so they never look like HTML tags.
--compare prints a unified diff and exits 1 when the snapshots differ.
Exit codes: 0 ok or equal, 1 different, 2 usage or input error.
"""
import argparse
import difflib
import json
import os
import re
import sys
import zipfile

REPORT_FILES = ('api-full.json', 'api-raw.json')
ACCOUNT_DIR = re.compile(r'^aws/(\d{12})/')

# Keys whose value is a run time or a clock reading.
VOLATILE_KEYS = {
    'timespent', 'timestamp', 'generatedAt', 'generated_at', 'scanTime', 'scanDate',
    'startTime', 'endTime', 'lastUpdated', 'duration_s',
}


def _ephemeral_port(m):
    # The emulator gives RDS and similar endpoints a port from the ephemeral range.
    return m.group(1) + ('{PORT}' if int(m.group(2)) >= 32768 else m.group(2))


# (pattern, replacement), applied in order to every key and string value.
SCRUBS = [
    # 2026-12-19T03:41:10.123+00:00, 2026-12-19 03:41:10
    (re.compile(r'\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?'), '{TIME}'),
    # name suffixes: -20261219-034838, -20261219034838, _20261219_052008, -20261219
    (re.compile(r'(?<=[-_])20\d{6}(?:[-_]?\d{6})?(?!\d)'), '{DATE}'),
    # name suffix: -1797651836 (epoch seconds)
    (re.compile(r'(?<=[-_])1[6-9]\d{8}(?!\d)'), '{EPOCH}'),
    # bash $RANDOM after an epoch suffix: eks-sim-fl-1797651836-15390
    (re.compile(r'(?<=\{EPOCH\}-)\d{1,5}(?!\d)'), '{RANDOM}'),
    # AgentCore runtime ids in log group names: ssv2_pg_bad_jwt_rt-s6ed2x9unq-DEFAULT
    (re.compile(r'(?<=_rt-)[a-z0-9]{10}(?=-DEFAULT\b)'), '{RTID}'),
    # bash $RANDOM in a Cognito domain prefix: ssv2-pg-os-7254.auth.<region>...
    (re.compile(r'(?<=-)\d{1,5}(?=\.auth\.)'), '{RANDOM}'),
    # CloudFormation physical name suffix: CFN-TestParameter-iPghJkm1e0YT
    (re.compile(r'\b(CFN-[A-Za-z0-9]+)-[A-Za-z0-9]{12}\b'), r'\1-{CFNID}'),
    # ssv2-<hex> (random stack names)
    (re.compile(r'\bssv2-[0-9a-f]{8,}\b'), 'ssv2-{RANDOM}'),
    # emulator resource ids: i-01ac4e436676281c6, vpc-..., subnet-..., sg-...
    (re.compile(r'\b([a-z]{1,12})-[0-9a-f]{17}\b'), r'\1-{ID}'),
    # multi-Region KMS key ids: mrk-4fa0aa8ca351484b8860b5c3c3049dc6
    (re.compile(r'\bmrk-[0-9a-f]{32}\b'), 'mrk-{ID}'),
    # CloudFront distribution ids: E60DF9NUDH2WV2 (E + 13, at least one digit)
    (re.compile(r'\bE(?=[A-Z0-9]{13}\b)(?=[A-Z]*\d)[A-Z0-9]{13}\b'), '{CFID}'),
    # random name suffixes: ss-test-s3-ty9py5p9g8r4zmnzmy5vbkzswtgoj4xr
    (re.compile(r'(?<=-)[a-z0-9]{32}\b'), '{RANDOM}'),
    # SHA-256 digests (Lambda code, image digests)
    (re.compile(r'\b[0-9a-f]{64}\b'), '{SHA256}'),
    # UUIDs: KMS key ids and the like
    (re.compile(r'\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b'), '{UUID}'),
    # ephemeral ports: https://127.0.0.1:36349, "Port 34793"
    (re.compile(r'(\b(?:127\.0\.0\.1|localhost):|\bPort )(\d{5})\b'), _ephemeral_port),
]
# Checks whose message is worked out from the characters of a name the seeds
# make random (digits of an epoch suffix, a random bucket name). Under these
# keys the message after the status word goes; the status [-1/1] stays.
FROM_NAME = {
    # S3Bucket: "Predictable: sequential numbers, common word: test"
    'UnpredictableBucketNames': (re.compile(r'^Predictable: .*$'), 'Predictable: {FROM-NAME}'),
}
# Checks that read a sample cut off by a time budget, so the number of events
# read changes between runs (400 vs 450). The count becomes {SAMPLED}; the
# status and the rest of the message stay. The three CloudTrail threat checks
# share one LookupEvents sample (CloudtrailThreatHelper.sampleEvents).
_SAMPLED_COUNT = (re.compile(r'\b\d+(?= (?:most recent )?event\(s\))'), '{SAMPLED}')
FROM_NAME.update({k: _SAMPLED_COUNT for k in (
    'cloudtrailThreatPrivilegeEscalation', 'cloudtrailThreatEnumeration', 'cloudtrailThreatLlmJacking')})
# A run of text between HTML tags, ';' or a line break, read as a ", " list.
SEGMENT = re.compile(r'[^<>;\n]+')
# How a check marks a list it cut short.
CUT_MARK = re.compile(r' \.\.\.$| \(\+\d+ more\)$')


class SnapshotError(Exception):
    pass


def _read_source(source):
    """Return ({relative path: bytes} for REPORT_FILES, sorted list of all files)."""
    files, wanted = [], {}
    if zipfile.is_zipfile(source):
        with zipfile.ZipFile(source) as z:
            for name in z.namelist():
                if name.endswith('/'):
                    continue
                files.append(name)
                if os.path.basename(name) in REPORT_FILES:
                    wanted[name] = z.read(name)
    elif os.path.isdir(source):
        for dirpath, _dirs, names in os.walk(source):
            for n in names:
                full = os.path.join(dirpath, n)
                rel = os.path.relpath(full, source).replace(os.sep, '/')
                files.append(rel)
                if n in REPORT_FILES:
                    with open(full, 'rb') as f:
                        wanted[rel] = f.read()
    else:
        raise SnapshotError(f'{source}: not a zip file or a folder')
    return wanted, sorted(files)


def _accounts(paths):
    return sorted({m.group(1) for p in paths for m in [ACCOUNT_DIR.match(p)] if m})


def _sort_segment(m):
    seg = m.group(0)
    if '{' not in seg or ', ' not in seg:
        return seg
    # Text before the list ("3 of 9 buckets: a, b") is not a list item: keep it
    # in place, so its counts still show in a diff and do not sort with the names.
    head, sep, first = seg.partition(': ')
    if not sep or '{' in head:
        head, sep, first = '', '', seg
    # A list the check cut short ("a, b, c ..." or "a, b (+3 more)") shows names
    # picked by sort order or listing order, which follow the random names: keep
    # the size and the cut marker only.
    cut = CUT_MARK.search(first)
    if cut:
        n = len(first[:cut.start()].split(', '))
        return f'{head}{sep}{{{n} ITEMS}}{cut.group(0)}'
    items = first.split(', ')
    return head + sep + ', '.join(sorted(items))


def _scrub_text(s, accounts):
    for i, acct in enumerate(accounts):
        s = s.replace(acct, f'{{ACCOUNT{i}}}')
    for pattern, repl in SCRUBS:
        s = pattern.sub(repl, s)
    return SEGMENT.sub(_sort_segment, s)


def _subStrings(obj, pattern, repl):
    if isinstance(obj, str):
        return pattern.sub(repl, obj)
    if isinstance(obj, list):
        return [_subStrings(v, pattern, repl) for v in obj]
    if isinstance(obj, dict):
        return {k: _subStrings(v, pattern, repl) for k, v in obj.items()}
    return obj


def _canon(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False)


def normalise(obj, accounts=()):
    """Return a copy of obj that does not change between two runs of the same scan.

    Two keys can scrub to the same text (two instances become 'EC2::i-{ID}').
    Their entries are then ordered by content and named key, key#2, ..., so the
    result does not depend on the ids the emulator picked.
    """
    if isinstance(obj, dict):
        groups = {}
        for k, v in obj.items():
            nk = _scrub_text(k, accounts) if isinstance(k, str) else k
            nv = '{VOLATILE}' if k in VOLATILE_KEYS else normalise(v, accounts)
            if k in FROM_NAME:
                nv = _subStrings(nv, *FROM_NAME[k])
            groups.setdefault(nk, []).append(nv)
        out = {}
        for nk, vals in groups.items():
            if len(vals) == 1:
                out[nk] = vals[0]
                continue
            for i, nv in enumerate(sorted(vals, key=_canon), 1):
                out[nk if i == 1 else f'{nk}#{i}'] = nv
        return out
    if isinstance(obj, list):
        items = [normalise(v, accounts) for v in obj]
        # Lists of names or of records (findings, resource lists) follow resource
        # names or ids. Mixed lists such as [status, message] and number series
        # keep their order.
        if items and (all(isinstance(v, str) for v in items) or all(isinstance(v, dict) for v in items)):
            items.sort(key=_canon)
        return items
    if isinstance(obj, str):
        return _scrub_text(obj, accounts)
    return obj


def snapshot(source):
    wanted, files = _read_source(source)
    accounts = _accounts(files)
    if not wanted:
        raise SnapshotError(f'{source}: no {" or ".join(REPORT_FILES)} found under aws/<account>/')
    reports = {}
    for path, data in sorted(wanted.items()):
        try:
            doc = json.loads(data)
        except ValueError as e:
            raise SnapshotError(f'{path}: not JSON ({e})')
        reports[_scrub_text(path, accounts)] = normalise(doc, accounts)
    return {
        'files': sorted(_scrub_text(f, accounts) for f in files),
        'reports': reports,
    }


def dumps(snap):
    return json.dumps(snap, indent=1, sort_keys=True, ensure_ascii=False) + '\n'


def compare(a, b, out=sys.stdout):
    with open(a, encoding='utf-8') as f:
        ta = f.read().splitlines(keepends=True)
    with open(b, encoding='utf-8') as f:
        tb = f.read().splitlines(keepends=True)
    diff = list(difflib.unified_diff(ta, tb, fromfile=a, tofile=b, n=3))
    if not diff:
        out.write('Snapshots are equal.\n')
        return 0
    out.writelines(diff)
    changed = sum(1 for d in diff if d[:1] in '+-' and d[:3] not in ('+++', '---'))
    out.write(f'\nSnapshots differ: {changed} changed line(s).\n')
    return 1


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    p.add_argument('source', nargs='?', help='output.zip or the adminlte/ folder')
    p.add_argument('--out', help='write the snapshot here (default: stdout)')
    p.add_argument('--compare', nargs=2, metavar=('A', 'B'), help='diff two snapshots')
    args = p.parse_args(argv)
    if args.compare and (args.source or args.out):
        p.error('--compare takes no SOURCE or --out')
    if not args.compare and not args.source:
        p.error('SOURCE is required')
    try:
        if args.compare:
            return compare(*args.compare)
        text = dumps(snapshot(args.source))
        if args.out:
            with open(args.out, 'w', encoding='utf-8') as f:
                f.write(text)
        else:
            sys.stdout.write(text)
    except (SnapshotError, OSError) as e:
        print(f'report-snapshot: {e}', file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
