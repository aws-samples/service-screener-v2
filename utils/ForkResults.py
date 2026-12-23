"""The one place that writes and reads the per-service files in __fork/.

Each scanned service leaves three files (names and JSON shapes are a contract:
the MCP server and users read them):

    <svc>.json         results, {region: {resource: {rule: [...]}}}
    <svc>.stat.json    {'resources', 'rules', 'exceptions', 'timespent'}
    <svc>.charts.json  {region: chart}

Anything else in __fork/ (error.txt, tail.txt, all.csv, sess-uuid, api.json,
CustomPage.*.json, checkpoint/, hidden files) is not a service file and is
ignored. Reads are in sorted service order.
"""
import json
import os

import constants as _C

_SUFFIXES = (
    ('stat', '.stat.json'),
    ('charts', '.charts.json'),
    ('results', '.json'),
)
# Same folder, same suffix, but not a service: constants.API_JSON.
_NOT_SERVICES = {'api'}


def _dir(forkDir):
    # Read _C.FORK_DIR at call time: CheckRunner and tests point it elsewhere.
    return _C.FORK_DIR if forkDir is None else str(forkDir)


def path(service, kind, forkDir=None):
    return os.path.join(_dir(forkDir), service + dict(_SUFFIXES)[kind])


def _parse(name):
    """'s3.stat.json' -> ('s3', 'stat'); None for a file that is not a service file."""
    for kind, suffix in _SUFFIXES:
        if name.endswith(suffix):
            service = name[:-len(suffix)]
            if not service or '.' in service or service in _NOT_SERVICES or service.startswith('CustomPage'):
                return None
            return service, kind
    return None


def _scan(forkDir):
    """{service: {kind, ...}} for the service files present."""
    d = _dir(forkDir)
    found = {}
    if not os.path.isdir(d):
        return found
    for name in os.listdir(d):
        parsed = _parse(name)
        if parsed is None or not os.path.isfile(os.path.join(d, name)):
            continue
        found.setdefault(parsed[0], set()).add(parsed[1])
    return found


def write(service, results, stat, charts, forkDir=None):
    """Write one service's results, stat and charts files."""
    for kind, data in (('results', results), ('stat', stat), ('charts', charts)):
        with open(path(service, kind, forkDir), 'w') as f:
            json.dump(data, f)


def load(service, kind, forkDir=None):
    """One service file, parsed. Raises OSError if it is missing and
    json.JSONDecodeError if it is empty or not JSON; callers choose what to skip."""
    with open(path(service, kind, forkDir)) as f:
        return json.load(f)


def read(forkDir=None):
    """[(service, {'results'?, 'stat'?, 'charts'?})], sorted by service.
    A kind whose file is missing is left out of that service's dict."""
    out = []
    for service, kinds in sorted(_scan(forkDir).items()):
        entry = {}
        for kind in ('results', 'stat', 'charts'):
            if kind in kinds:
                entry[kind] = load(service, kind, forkDir)
        out.append((service, entry))
    return out


def completedServices(forkDir=None):
    """Sorted services whose results file (<svc>.json) is written."""
    return sorted(s for s, kinds in _scan(forkDir).items() if 'results' in kinds)
