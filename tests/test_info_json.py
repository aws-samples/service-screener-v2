"""info.json holds the per-service rule counts the report shows (Reporter.acquireStatInfo).

scripts/RuleCount.py writes it from services/*/*reporter.json; this test fails when a check
was added or removed without rerunning it.
"""
import json
import os

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _reporter_counts():
    counts = {}
    services = os.path.join(REPO, 'services')
    for d in sorted(os.scandir(services), key=lambda e: e.name):
        if not d.is_dir():
            continue
        for f in os.scandir(d.path):
            if f.is_file() and f.name.endswith('reporter.json'):
                with open(f.path, encoding='utf-8') as fh:
                    # Same name mapping as scripts/RuleCount.py.
                    counts['lambda' if d.name == 'lambda_' else d.name] = len(json.load(fh))
    return counts


def test_info_json_matches_reporter_files():
    with open(os.path.join(REPO, 'info.json'), encoding='utf-8') as f:
        info = json.load(f)
    expected = _reporter_counts()
    diff = {k: (info.get(k), expected.get(k))
            for k in set(info) | set(expected) if info.get(k) != expected.get(k)}
    assert not diff, ('info.json is stale, run `python3 scripts/RuleCount.py`; '
                      f'(info.json, reporter) per service: {diff}')
