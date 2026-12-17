"""Modernize page model: pathways.json + buildPathways over findings rows."""
import glob
import json
import os

import pytest

from utils.CustomPage.Pages.Modernize.Modernize import buildPathways, loadPathways
from utils.CustomPage.Pages.Modernize.ModernizePageBuilder import ModernizePageBuilder

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MODEL = {
    'tracks': [
        {'id': 'graviton', 'name': 'Graviton', 'description': 'd', 'pathways': [
            {'id': 'ec2-g', 'name': 'EC2 to Graviton', 'service': 'ec2', 'rule': 'EC2Graviton',
             'target': 'Graviton', 'why': 'w1'},
            {'id': 'lambda-arm', 'name': 'Lambda to arm64', 'service': 'lambda', 'rule': 'UseArmArchitecture',
             'target': 'arm64', 'why': 'w2'},
        ]},
        {'id': 'db', 'name': 'Database', 'description': 'd', 'pathways': [
            {'id': 'aurora', 'name': 'To Aurora', 'service': 'rds', 'rule': 'ConsiderAurora',
             'target': 'Aurora', 'why': 'w3'},
        ]},
    ]
}


def row(service, check, resource, status='New'):
    # Shaped like customPage_findings.findings (one row per flagged resource).
    return {'service': service, 'Region': 'us-east-1', 'Check': check, 'Type': 'Cost',
            'ResourceID': resource, 'Severity': 'Low', 'Status': status}


def _pathways(result):
    return {p['id']: p for t in result['tracks'] for p in t['pathways']}


def test_counts_flagged_resources_per_pathway():
    findings = [row('EC2', 'EC2Graviton', 'i-1'), row('EC2', 'EC2Graviton', 'i-2'),
                row('LAMBDA', 'UseArmArchitecture', 'fn-1')]
    result = buildPathways(findings, MODEL)
    p = _pathways(result)
    assert p['ec2-g']['count'] == 2
    assert p['lambda-arm']['count'] == 1
    assert p['ec2-g'] == {'id': 'ec2-g', 'name': 'EC2 to Graviton', 'service': 'EC2',
                          'check': 'EC2Graviton', 'count': 2, 'target': 'Graviton', 'why': 'w1'}
    assert result['tracks'][0]['count'] == 3
    assert result['total'] == 3


def test_suppressed_rows_are_not_counted():
    findings = [row('EC2', 'EC2Graviton', 'i-1'), row('EC2', 'EC2Graviton', 'i-2', 'Suppressed'),
                row('RDS', 'ConsiderAurora', 'db-1', 'Suppressed')]
    p = _pathways(buildPathways(findings, MODEL))
    assert p['ec2-g']['count'] == 1
    assert 'aurora' not in p


def test_zero_pathways_and_empty_tracks_are_hidden():
    result = buildPathways([row('EC2', 'EC2Graviton', 'i-1')], MODEL)
    assert [t['id'] for t in result['tracks']] == ['graviton']
    assert [p['id'] for p in result['tracks'][0]['pathways']] == ['ec2-g']
    assert buildPathways([], MODEL) == {'tracks': [], 'total': 0}
    assert buildPathways(None, MODEL) == {'tracks': [], 'total': 0}


def test_unknown_checks_and_bad_rows_are_ignored():
    findings = [row('EC2', 'NotAModernizeCheck', 'i-1'), row('S3', 'EC2Graviton', 'b-1'),
                {'service': 'EC2'}, 'junk', None, row('EC2', 'EC2Graviton', 'i-2')]
    model = {'tracks': [{'id': 't', 'name': 'T', 'pathways': [
        {'id': 'x', 'service': 'ec2', 'rule': 'NoSuchRule'},
        {'id': 'y', 'service': '', 'rule': 'EC2Graviton'},
        {'id': 'ec2-g', 'service': 'ec2', 'rule': 'EC2Graviton'}]}]}
    p = _pathways(buildPathways(findings, model))
    assert list(p) == ['ec2-g']
    assert p['ec2-g']['count'] == 1


def test_per_check_rows_with_resources_count():
    # Screener.generateBasicCustomPageData rows: one per check, with a count.
    findings = [{'service': 'EC2', 'Check': 'EC2Graviton', 'Resources': 4},
                {'service': 'RDS', 'Check': 'ConsiderAurora', 'Resources': 0}]
    p = _pathways(buildPathways(findings, MODEL))
    assert p['ec2-g']['count'] == 4
    assert 'aurora' not in p


def _reporter(service):
    files = glob.glob(os.path.join(ROOT, 'services', '*', service + '.reporter.json'))
    assert len(files) == 1, 'no reporter for service ' + service
    return files[0]


def _all_pathways():
    return [p for t in loadPathways()['tracks'] for p in t['pathways']]


@pytest.mark.parametrize('pathway', _all_pathways(), ids=lambda p: p['service'] + ':' + p['rule'])
def test_every_rule_in_pathways_json_exists(pathway):
    reporterFile = _reporter(pathway['service'])
    with open(reporterFile) as f:
        assert pathway['rule'] in json.load(f), \
            'pathways.json rule {} missing from {}'.format(pathway['rule'], reporterFile)
    # A driver of that service still sets the result.
    code = ''
    for py in glob.glob(os.path.join(os.path.dirname(reporterFile), '**', '*.py'), recursive=True):
        with open(py) as f:
            code += f.read()
    assert ("'" + pathway['rule'] + "'") in code or ('"' + pathway['rule'] + '"') in code


def test_pathways_json_is_well_formed():
    ids = set()
    tracks = loadPathways()['tracks']
    assert tracks
    for t in tracks:
        assert t['id'] and t['name'] and t['pathways']
        for p in t['pathways']:
            for key in ('id', 'name', 'service', 'rule', 'target', 'why'):
                assert p.get(key), '{} missing {}'.format(p.get('id'), key)
            assert p['id'] not in ids
            ids.add(p['id'])


def test_adminlte_page_has_no_cdn_or_beta():
    pb = ModernizePageBuilder.__new__(ModernizePageBuilder)
    pb.service = 'CPModernize'
    pb.generateCard = lambda **kw: kw['html']
    pb.generateRowWithCol = lambda **kw: kw['items'][0][0]
    pb.getHtmlId = lambda el='': el
    html = ''.join(pb.buildContentSummary_customPage()) + ''.join(pb.buildContentDetail_customPage())
    assert '#/page/modernize' in html
    assert 'd3js' not in html and 'unpkg' not in html and 'Beta' not in html
    assert not getattr(pb, 'jsLib', [])


def test_output_generator_builds_modernize_from_findings():
    from utils.OutputGenerator import OutputGenerator
    og = OutputGenerator.__new__(OutputGenerator)
    data = og._extract_modernize({'findings': [row('EC2', 'EC2Graviton', 'i-1')],
                                  'suppressed': [row('EC2', 'EC2Graviton', 'i-2', 'Suppressed')]})
    p = _pathways(data)
    assert p['ec2-graviton']['count'] == 1
    assert og._extract_modernize({}) == {'tracks': [], 'total': 0}
