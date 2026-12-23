#!/usr/bin/env python3
"""Write docs/THIRD_PARTY_LICENSES.md: the licence of each direct dependency.

    python3 scripts/third_party_licenses.py            # write the file
    python3 scripts/third_party_licenses.py --check    # exit 1 when the file is out of date
    python3 scripts/third_party_licenses.py --offline  # no PyPI lookups

Python packages come from the requirement files in REQUIREMENTS. A package that is
installed at the same version is read from its installed metadata; any other is read
from the PyPI JSON API (https://pypi.org/pypi/<name>/<version>/json). A range such
as mcp>=1.28.0,<2 is listed as the range itself, with the licence of the newest
release it allows. The JavaScript packages are the production "dependencies" of
cloudscape-ui/package.json, read offline from cloudscape-ui/package-lock.json at
their locked versions. The libraries vendored in adminlte/aws/res/ are listed from
BUNDLED.

--check never uses the network or the installed packages: it checks that the file
lists every dependency at its current pin (or range), with no extra rows, and takes
the licence of an unchanged row from the file. A new release inside a range does not
make it fail.

Run it from the repo root after a dependency bump.
Exit codes: 0 ok, 1 --check found a difference, 2 a licence could not be read.
"""
import argparse
import importlib.metadata as md
import json
import os
import re
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, 'docs', 'THIRD_PARTY_LICENSES.md')
PACKAGE_JSON = os.path.join(ROOT, 'cloudscape-ui', 'package.json')
PACKAGE_LOCK = os.path.join(ROOT, 'cloudscape-ui', 'package-lock.json')

# (requirement file, what installs it)
REQUIREMENTS = [
    ('requirements.txt', 'Scanner'),
    ('usecases/mcp/mcp_server/requirements.txt', 'MCP server'),
    ('usecases/scheduler/src/infra/requirements.txt', 'Scheduler (CDK)'),
    ('usecases/scheduler/src/lambda/ssv2_resultProcesser/requirements.txt', 'Scheduler (Lambda)'),
]

# Libraries vendored under adminlte/aws/res/ and copied into every HTML report.
# (folder under adminlte/aws/res/, name, version, licence, url). Versions are from the
# file headers. Update this when a vendored file changes; a test checks every
# plugins/ folder is listed.
BUNDLED = [
    ('dist', 'AdminLTE', '3.1.0', 'MIT', 'https://github.com/ColorlibHQ/AdminLTE'),
    ('plugins/bootstrap', 'Bootstrap', '4.6.0', 'MIT', 'https://getbootstrap.com/'),
    ('plugins/chart.js', 'Chart.js', '2.9.4', 'MIT', 'https://www.chartjs.org/'),
    ('plugins/datatables', 'DataTables', '1.11.4', 'MIT', 'https://datatables.net/'),
    ('plugins/datatables-bs4', 'DataTables Bootstrap 4', '1.11.4', 'MIT', 'https://datatables.net/'),
    ('plugins/datatables-buttons', 'DataTables Buttons (includes FileSaver.js 1.3.3, MIT)', '2.2.2', 'MIT',
     'https://datatables.net/extensions/buttons/'),
    ('plugins/datatables-responsive', 'DataTables Responsive', '2.2.9', 'MIT',
     'https://datatables.net/extensions/responsive/'),
    ('plugins/fontawesome-free', 'Font Awesome Free', '5.15.3', 'Icons CC-BY-4.0, fonts OFL-1.1, code MIT',
     'https://fontawesome.com/license/free'),
    ('plugins/icheck-bootstrap', 'icheck-bootstrap', '3.0.1', 'MIT', 'https://github.com/bantikyan/icheck-bootstrap'),
    ('plugins/jquery', 'jQuery', '3.6.0', 'MIT', 'https://jquery.com/'),
    ('plugins/overlayScrollbars', 'OverlayScrollbars', '1.13.0', 'MIT', 'https://kingsora.github.io/OverlayScrollbars/'),
    ('plugins/select2', 'Select2', '4.0.13', 'MIT', 'https://select2.org/'),
]

REQ_RE = re.compile(r'^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(.*)$')
CLASSIFIER = 'License :: OSI Approved :: '


def read_requirements(path):
    """Yield (name, spec) for each package line; spec is '==1.2' or '>=1,<2'."""
    with open(os.path.join(ROOT, path)) as f:
        for line in f:
            line = line.split('#', 1)[0].strip()
            if not line or line.startswith('-'):
                continue
            m = REQ_RE.match(line)
            if m:
                yield m.group(1), m.group(2).replace(' ', '')


def licence_name(expression, classifiers, text):
    """One short licence name from the metadata fields, best source first."""
    if expression:
        return expression
    names = [c[len(CLASSIFIER):] for c in classifiers if c.startswith(CLASSIFIER)]
    if names:
        return '; '.join(names)
    text = (text or '').strip()
    if text and '\n' not in text and len(text) <= 60:
        return text
    return ''


def from_installed(name, version):
    try:
        dist = md.distribution(name)
    except md.PackageNotFoundError:
        return None
    if version and dist.version != version:
        return None
    meta = dist.metadata
    return dist.version, licence_name(meta.get('License-Expression'),
                                      meta.get_all('Classifier') or [], meta.get('License'))


def pypi_json(name, version=''):
    url = 'https://pypi.org/pypi/%s/%sjson' % (name, version + '/' if version else '')
    with urllib.request.urlopen(url, timeout=30) as r:  # nosec B310: fixed https URL
        return json.load(r)


def from_pypi(name, version, spec):
    if not version:
        # A range: read the newest release it allows.
        from packaging.specifiers import SpecifierSet
        from packaging.version import Version
        allowed = SpecifierSet(spec)
        version = str(max(v for v in map(Version, pypi_json(name)['releases'])
                          if not v.is_prerelease and v in allowed))
    info = pypi_json(name, version)['info']
    return info['version'], licence_name(info.get('license_expression'),
                                         info.get('classifiers') or [], info.get('license'))


def python_rows(offline, known=None):
    """known: {(name, version shown, used by): licence} from the file (--check)."""
    rows = []
    for path, used_by in REQUIREMENTS:
        for name, spec in read_requirements(path):
            pinned = spec[2:] if spec.startswith('==') else ''
            # A range is shown as the range, so a new release inside it changes nothing.
            shown = pinned or spec
            if known is not None:
                licence = known.get((name, shown, used_by), '')
            else:
                found = from_installed(name, pinned)
                if not found and not offline:
                    found = from_pypi(name, pinned, spec)
                licence = found[1] if found else ''
            rows.append((name, shown, licence, 'https://pypi.org/project/%s/' % name, used_by))
    return rows


def bundled_rows():
    return [(name, version, licence, url, 'HTML report (`adminlte/aws/res/%s`)' % folder)
            for folder, name, version, licence, url in BUNDLED]


ROW_RE = re.compile(r'^\| \[(.+?)\]\(.*?\) \| (.*?) \| (.*?) \| (.*?) \|$')


def read_known(path):
    """{(name, version, used by): licence} for every table row in the file."""
    known = {}
    if os.path.isfile(path):
        with open(path) as f:
            for line in f:
                m = ROW_RE.match(line.rstrip('\n'))
                if m and m.group(3) != 'unknown':
                    known[(m.group(1), m.group(2), m.group(4))] = m.group(3)
    return known


def js_rows():
    with open(PACKAGE_JSON) as f:
        deps = json.load(f).get('dependencies', {})
    with open(PACKAGE_LOCK) as f:
        locked = json.load(f)['packages']
    rows = []
    for name in sorted(deps):
        entry = locked.get('node_modules/' + name, {})
        rows.append((name, entry.get('version', deps[name]), entry.get('license', ''),
                     'https://www.npmjs.com/package/' + name, 'Report UI (bundled)'))
    return rows


def project_version():
    with open(os.path.join(ROOT, 'setup.py')) as f:
        return re.search(r"version='([^']+)'", f.read()).group(1)


def table(rows):
    out = ['| Package | Version | Licence | Used by |', '|---|---|---|---|']
    for name, version, licence, url, used_by in rows:
        out.append('| [%s](%s) | %s | %s | %s |' % (name, url, version, licence or 'unknown', used_by))
    return out


def render(py, js, bundled):
    lines = [
        '# Third-party licences',
        '',
        'Service Screener v2 %s is licensed under Apache-2.0 ([LICENSE](../LICENSE)).' % project_version(),
        'The AdminLTE notice is in [NOTICE](../NOTICE).',
        '',
        'This file lists the direct dependencies and their licences. Their own dependencies',
        'are not listed. Made by `scripts/third_party_licenses.py`; do not edit by hand.',
        '',
        '## Python',
        '',
        *table(py),
        '',
        '## JavaScript',
        '',
        'Production `dependencies` of `cloudscape-ui/package.json`, at the versions in',
        '`package-lock.json`. Build and test tools (`devDependencies`) are not shipped.',
        '',
        *table(js),
        '',
        '## Bundled in the HTML report',
        '',
        'Vendored files in `adminlte/aws/res/`, copied into every AdminLTE report and `output.zip`.',
        'The report also loads Ionicons 2.0.1 (MIT) from `code.ionicframework.com`; it is not shipped.',
        '',
        *table(bundled),
        '',
    ]
    return '\n'.join(lines)


def check(path=None):
    """0 when the file lists exactly the current dependencies; no network."""
    path = path or OUT
    known = read_known(path)
    py, js, bundled = python_rows(True, known), js_rows(), bundled_rows()
    with open(path) as f:
        same = f.read() == render(py, js, bundled)
    if same:
        print('up to date')
        return 0
    missing = [r[0] for r in py if not r[2]]
    print('%s is out of date%s; run python3 scripts/third_party_licenses.py' % (
        os.path.relpath(path, ROOT),
        ' (new or changed: %s)' % ', '.join(missing) if missing else ''))
    return 1


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n', 1)[0])
    ap.add_argument('--check', action='store_true', help='compare with the file, write nothing; no network')
    ap.add_argument('--offline', action='store_true', help='no PyPI lookups')
    args = ap.parse_args()

    if args.check:
        return check()
    py, js, bundled = python_rows(args.offline), js_rows(), bundled_rows()
    text = render(py, js, bundled)
    unknown = [r[0] for r in py + js if not r[2]]
    with open(OUT, 'w') as f:
        f.write(text)
    print('wrote %s: %d Python, %d JavaScript' % (os.path.relpath(OUT, ROOT), len(py), len(js)))
    if unknown:
        print('licence unknown: ' + ', '.join(unknown), file=sys.stderr)
        return 2
    return 0


if __name__ == '__main__':
    sys.exit(main())
