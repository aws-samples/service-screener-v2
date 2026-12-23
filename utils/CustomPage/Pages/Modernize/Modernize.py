"""Modernize page model.

Reuses the scan's own findings: no AWS calls. pathways.json maps
track -> pathway -> (service, check id, suggested target, why). Each pathway
counts the active (not suppressed) findings rows of its check, the same rows
the Findings page shows. Pathways with no resources are dropped, and so are
tracks left with no pathways.

When the scan also has Cost Optimization Hub data (customPage_coh), a pathway
gets 'savings': the estimated monthly savings of the COH recommendations whose
resource is one of the pathway's flagged resources. No COH data, no match: no
'savings' key.

A pathway with 'match' (a list of lower-case words) splits one check by engine:
it counts the resources whose finding text for that check (the scan's per
service 'detail', region -> resource -> {check: text}) holds one of the words.
selfManagedDataStoreOnEc2 names the engine (port name or server package), so
the managed track maps it to RDS, ElastiCache, OpenSearch and so on without a
second finding on the same instance.

A 'match' pathway also gets 'confirmed': how many of its resources were found
in SSM Inventory (the finding text starts with an inventory prefix and names
the engine before the first ';'). The rest come from security group ports
only, so the page shows them as Likely.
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


def resourceKey(value):
    """'EC2::i-1', 'arn:aws:ec2:us-east-1:1:instance/i-1' and 'i-1' all -> 'i-1'."""
    s = str(value or '').strip()
    if '::' in s:
        s = s.rsplit('::', 1)[1]
    return s.rsplit('/', 1)[-1].rsplit(':', 1)[-1]


def _savingsIndex(coh):
    """{resource key: {recommendation id: monthly savings}} from customPage_coh."""
    index = {}
    recs = (coh or {}).get('recommendations') if isinstance(coh, dict) else None
    for i, rec in enumerate(recs or []):
        if not isinstance(rec, dict):
            continue
        amount = rec.get('monthly_savings', rec.get('estimatedMonthlySavings'))
        if isinstance(amount, bool) or not isinstance(amount, (int, float)) or amount <= 0:
            continue
        recId = str(rec.get('id') or i)
        resources = rec.get('affected_resources', rec.get('affectedResources')) or []
        for res in resources if isinstance(resources, list) else []:
            ids = [res.get('id'), res.get('arn')] if isinstance(res, dict) else [res]
            for rid in ids:
                key = resourceKey(rid)
                if key:
                    index.setdefault(key, {})[recId] = float(amount)
    return index


def _matchSavings(resources, index):
    """{recommendation id: monthly savings} for the given resource keys."""
    matched = {}
    for key in resources:
        matched.update(index.get(key, {}))
    return matched


def serviceDetails(apiResultArray):
    """{service: detail} from the scan results ({'ec2': {'detail': {...}}, ...})."""
    out = {}
    for service, data in (apiResultArray or {}).items():
        if isinstance(data, dict) and isinstance(data.get('detail'), dict):
            out[str(service).lower()] = data['detail']
    return out


# Finding texts that start with one of these come from SSM Inventory (an
# installed server package), not from security group ports. Lower case.
CONFIRMED_PREFIXES = ('confirmed by ssm inventory', 'data store server package(s) installed')


def _confirmed(text, words):
    """True when the lower-cased finding text names one of words as found in
    SSM Inventory. Port text after the first ';' is not inventory evidence."""
    return text.startswith(CONFIRMED_PREFIXES) and any(w in text.split(';', 1)[0] for w in words)


def _matchedResources(details, service, rule, words):
    """{(region, resource id): confirmed} for the resources whose finding text
    for rule holds one of words; confirmed is True when SSM Inventory found it."""
    hits = {}
    regions = (details or {}).get(service)
    for region, resources in (regions.items() if isinstance(regions, dict) else ()):
        for rid, checks in (resources.items() if isinstance(resources, dict) else ()):
            if not isinstance(checks, dict) or rule not in checks:
                continue
            # The finding text, or {'value': text, 'shortDesc': ...} once the
            # report has enriched the detail: match the text only.
            value = checks[rule]
            text = str(value.get('value', '') if isinstance(value, dict) else value).lower()
            if any(w in text for w in words):
                hits[(region, rid)] = _confirmed(text, words)
    return hits


def buildPathways(findings, model=None, coh=None, details=None):
    """Count flagged resources per pathway.

    findings: rows shaped like customPage_findings.findings
              ({'service': 'EC2', 'Check': 'EC2Graviton', 'Status': 'New', ...}).
    coh:      customPage_coh (optional), for estimated monthly savings.
    details:  {service: detail} (optional, see serviceDetails), for 'match'
              pathways. Without it those pathways count nothing.
    Returns {'tracks': [...], 'total': N}; 'total' counts flags, so a resource
    on two pathways counts twice. Savings never count one recommendation twice
    within a track, or within the page total.
    """
    if model is None:
        model = loadPathways()

    counts = {}
    resources = {}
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
        rid = resourceKey(row.get('ResourceID'))
        if rid:
            resources.setdefault(key, set()).add(rid)

    index = _savingsIndex(coh)
    allSaved = {}

    tracks = []
    total = 0
    for track in model.get('tracks', []):
        pathways = []
        trackSaved = {}
        for p in track.get('pathways', []):
            service = str(p.get('service', '')).lower()
            rule = p.get('rule')
            if not service or not rule:
                continue
            words = [str(w).lower() for w in p.get('match') or [] if w]
            if words:
                hits = _matchedResources(details, service, rule, words)
                n = len(hits)
                flagged = {resourceKey(rid) for _, rid in hits}
                confirmed = sum(hits.values())
            else:
                confirmed = None
                n = counts.get((service, rule), 0)
                flagged = resources.get((service, rule), ())
            if n <= 0:
                continue
            item = {
                'id': p.get('id', service + '-' + rule),
                'name': p.get('name', rule),
                # Upper-case, like the Findings rows, for the Findings link.
                'service': service.upper(),
                'check': rule,
                'count': n,
                'target': p.get('target', ''),
                'why': p.get('why', ''),
            }
            if p.get('likely'):
                item['likely'] = True
            if confirmed is not None:
                item['confirmed'] = confirmed
            saved = _matchSavings(flagged, index)
            if saved:
                item['savings'] = round(sum(saved.values()), 2)
                trackSaved.update(saved)
            pathways.append(item)
        if not pathways:
            continue
        trackTotal = sum(p['count'] for p in pathways)
        total += trackTotal
        out = {
            'id': track.get('id', ''),
            'name': track.get('name', ''),
            'description': track.get('description', ''),
            'count': trackTotal,
            'pathways': pathways,
        }
        if trackSaved:
            out['savings'] = round(sum(trackSaved.values()), 2)
            allSaved.update(trackSaved)
        tracks.append(out)

    result = {'tracks': tracks, 'total': total}
    if allSaved:
        result['savings'] = round(sum(allSaved.values()), 2)
    return result


class Modernize(CustomObject):
    # Nothing to record per resource: the page reads the findings after the scan.
    ResourcesToTrack = {}

    def __init__(self):
        super().__init__()

    def build(self):
        # The data is built from the findings in OutputGenerator
        # (buildPathways), once workItem.xlsx exists.
        return
