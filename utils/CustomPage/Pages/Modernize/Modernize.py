"""Modernize page model.

Reuses the scan's own findings: no AWS calls. pathways.json maps
track -> pathway -> (service, check id, suggested target, why). Each pathway
counts the active (not suppressed) findings rows of its check, the same rows
the Findings page shows. Pathways with no resources are dropped, and so are
tracks left with no pathways.
"""
import json
import os

from utils.CustomPage.CustomObject import CustomObject

PATHWAYS_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'pathways.json')


def loadPathways(path=PATHWAYS_FILE):
    with open(path, 'r') as f:
        return json.load(f)


def _rowCount(row):
    # Findings rows are one per resource. The fallback rows built by
    # Screener.generateBasicCustomPageData are one per check with 'Resources'.
    n = row.get('Resources', 1)
    if isinstance(n, bool) or not isinstance(n, int):
        return 1
    return n


def buildPathways(findings, model=None):
    """Count flagged resources per pathway.

    findings: rows shaped like customPage_findings.findings
              ({'service': 'EC2', 'Check': 'EC2Graviton', 'Status': 'New', ...}).
    Returns {'tracks': [...], 'total': N}; 'total' counts flags, so a resource
    on two pathways counts twice.
    """
    if model is None:
        model = loadPathways()

    counts = {}
    for row in findings or []:
        if not isinstance(row, dict):
            continue
        if str(row.get('Status', '')).strip().lower() == 'suppressed':
            continue
        service = str(row.get('service', '')).strip().lower()
        check = row.get('Check')
        if not service or not check:
            continue
        key = (service, str(check))
        counts[key] = counts.get(key, 0) + _rowCount(row)

    tracks = []
    total = 0
    for track in model.get('tracks', []):
        pathways = []
        for p in track.get('pathways', []):
            service = str(p.get('service', '')).lower()
            rule = p.get('rule')
            if not service or not rule:
                continue
            n = counts.get((service, rule), 0)
            if n <= 0:
                continue
            pathways.append({
                'id': p.get('id', service + '-' + rule),
                'name': p.get('name', rule),
                # Upper-case, like the Findings rows, for the Findings link.
                'service': service.upper(),
                'check': rule,
                'count': n,
                'target': p.get('target', ''),
                'why': p.get('why', ''),
            })
        if not pathways:
            continue
        trackTotal = sum(p['count'] for p in pathways)
        total += trackTotal
        tracks.append({
            'id': track.get('id', ''),
            'name': track.get('name', ''),
            'description': track.get('description', ''),
            'count': trackTotal,
            'pathways': pathways,
        })

    return {'tracks': tracks, 'total': total}


class Modernize(CustomObject):
    # Nothing to record per resource: the page reads the findings after the scan.
    ResourcesToTrack = {}

    def __init__(self):
        super().__init__()

    def build(self):
        # The data is built from the findings in OutputGenerator
        # (buildPathways), once workItem.xlsx exists.
        return
