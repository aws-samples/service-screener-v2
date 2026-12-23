"""PBMY (opt-in playbook view): its map, and the SHIP KPI block in framework_PBMY.kpi."""
import json
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.ArguParser import ArguParser  # noqa: E402
from utils.Config import Config  # noqa: E402
from frameworks.Framework import Framework  # noqa: E402
from frameworks.PBMY.PBMY import PBMY  # noqa: E402


def _card(crit, resources):
    return {'criticality': crit, 'shortDesc': 'x', '__links': [],
            '__affectedResources': resources}


DATA = {
    'iam': {'summary': {
        'iamActiveKeyUnused': _card('M', {'GLOBAL': ['User::a', 'User::b']}),
        'unusedRole': _card('L', {'GLOBAL': ['Role::r1']}),
        'consoleLastAccess90': _card('M', {'GLOBAL': ['User::c']}),
        'consoleLastAccess365': _card('M', {'GLOBAL': ['User::d', 'User::e']}),
        'rootMfaActive': _card('H', {'GLOBAL': ['User::<b>root_id</b>']}),
    }},
    'guardduty': {'summary': {
        'S3ProtectionDisabled': _card('H', {'us-east-1': ['Detector::1'], 'ap-southeast-1': ['Detector::2']}),
    }},
    # Earlier frameworks and metadata in api-full.json are not services.
    'framework_CIS': {'summary': {'mcn': [1, 2, 3]}},
    '__metadata': {'accountId': '1'},
}


def _pbmy(data):
    Config.init()
    fw = PBMY(data)
    fw.readFile()
    fw.generateMappingInformation()
    return fw


def _kpi(fw):
    return {k['id']: k for k in fw.apiExtras()['kpi']}


def test_opt_in_not_default():
    rule = ArguParser.CLI_ARGUMENT_RULES['frameworks']
    assert 'PBMY' not in rule['default'].split(',')


def test_map_has_manual_rows_and_short_titles():
    m = json.load(open(os.path.join(ROOT, 'frameworks', 'PBMY', 'map.json')))
    rows = [(c, s, v) for c, ss in m['mapping'].items() for s, v in ss.items()]
    assert len(rows) == 69
    assert any(not v for _, _, v in rows), 'process items are manual evidence rows'
    assert all(len(s.split(' ', 1)[1]) <= 60 for _, s, _ in rows)


def test_kpi_counts_from_findings():
    k = _kpi(_pbmy(DATA))
    assert k['openHighFindings']['value'] == 3  # root + 2 detectors
    assert k['unusedAccessKeys']['value'] == 2
    assert k['unusedRoles']['value'] == 1
    assert k['unusedPasswords']['value'] == 3
    # 4.1c maps guardduty.S3ProtectionDisabled (H); 7.7 maps iam.rootMfaActive (H).
    assert k['failedHighControls']['value'] == 2
    assert all(v['status'] == 'evaluated' for kid, v in k.items() if kid != 'openExposureFindings')


def test_exposure_kpi_is_a_placeholder():
    k = _kpi(_pbmy(DATA))['openExposureFindings']
    assert k['value'] is None and k['status'] == 'notEvaluated' and k['note']


def test_kpi_not_evaluated_without_iam():
    k = _kpi(_pbmy({'guardduty': DATA['guardduty']}))
    assert k['unusedAccessKeys'] == {'id': 'unusedAccessKeys', 'label': k['unusedAccessKeys']['label'],
                                     'value': None, 'status': 'notEvaluated', 'note': 'IAM was not scanned.'}
    assert k['openHighFindings']['value'] == 2


def test_kpi_not_evaluated_with_no_scan():
    k = _kpi(_pbmy({}))
    assert all(v['value'] is None and v['status'] == 'notEvaluated' for v in k.values())


def test_adminlte_page_builds_without_a_reference_link():
    # PBMY metadata has no '_' (no public link); the page must still build.
    from frameworks.FrameworkPageBuilder import FrameworkPageBuilder
    Config.init()
    html = ''.join(FrameworkPageBuilder.create('PBMY', {}).buildContentSummary())
    assert 'AI-driven attack defence playbook' in html and 'Read more' not in html
    html = ''.join(FrameworkPageBuilder.create('RMiT', {}).buildContentSummary())
    assert 'Read more' in html


def test_other_frameworks_add_nothing():
    assert Framework({}).apiExtras() == {}
