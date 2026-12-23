"""framework_<NAME>.controls: the structured view of the HTML rows the AdminLTE page shows."""
import glob
import json
import os
import sys
from unittest.mock import MagicMock

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Config import Config  # noqa: E402
from utils.Tools import htmlLink  # noqa: E402
from frameworks.Framework import Framework  # noqa: E402

FRAMEWORKS = sorted(os.path.basename(os.path.dirname(p))
                    for p in glob.glob(os.path.join(ROOT, 'frameworks', '*', 'map.json')))
# Frameworks with a title for every control: in the map keys, or in the map's 'titles' (IRDAI).
TITLED = {'IRDAI', 'PBMY', 'SOC2', 'WAFS2027'}

URL1 = 'https://docs.aws.amazon.com/a.html'
URL2 = 'https://docs.aws.amazon.com/b.html'


def _base(name, data=None):
    Config.init()
    fw = Framework(data or {})
    fw.framework = name
    fw.readFile()
    return fw


def _firstMappedCheck(fw):
    for cat, sects in fw.map['mapping'].items():
        for sect, maps in sects.items():
            for m in maps:
                if not m.endswith('.$length'):
                    return cat, sect, m
    raise AssertionError('no mapped check')


@pytest.mark.parametrize('name', FRAMEWORKS)
def test_controls_follow_details(name):
    fw = _base(name)
    details = fw.generateMappingInformation()
    assert len(fw.controls) == len(details)
    flat = [(c, s, maps) for c, ss in fw.map['mapping'].items() for s, maps in ss.items()]
    for row, ctl, (cat, sect, maps) in zip(details, fw.controls, flat):
        assert (ctl['category'], ctl['section'], ctl['status']) == (row[0], row[1], row[2])
        assert [f"{c['service']}.{c['check']}" for c in ctl['checks']] == [m for m in maps if m]
        # no data: no service was scanned, so every check except '$length' is notRun
        assert all(c['status'] == 'notRun' for c in ctl['checks'] if c['check'] != '$length')
        assert ctl['references'] == []
        assert ctl['id']
    ids = [c['id'] for c in fw.controls]
    assert len(ids) == len(set(ids)), 'control ids must be unique'
    titled = all(c['title'] for c in fw.controls)
    assert titled == (name in TITLED)


@pytest.mark.parametrize('name', FRAMEWORKS)
def test_failed_check_and_references(name):
    fw = _base(name)
    cat, sect, m = _firstMappedCheck(fw)
    serv, check = m.split('.')
    links = [htmlLink(URL1, 'Doc &amp; A'), htmlLink(URL2, 'Doc B'), htmlLink(URL1, 'Doc A again')]
    fw.data = {serv: {'summary': {check: {'shortDesc': 'd', '__affectedResources': {'us-east-1': ['r1']},
                                          '__links': links}}}}
    details = fw.generateMappingInformation()
    i = next(i for i, d in enumerate(details) if d[0] == cat and d[1] == sect)
    ctl = fw.controls[i]
    assert ctl['status'] == -1 == details[i][2]
    assert {'service': serv, 'check': check, 'status': 'fail'} in ctl['checks']
    # deduped by URL, first title kept, entities decoded
    assert ctl['references'] == [{'title': 'Doc & A', 'url': URL1}, {'title': 'Doc B', 'url': URL2}]


@pytest.mark.parametrize('cat,sect,expected', [
    ('CloudTrail.', '1', ('CloudTrail.1', '')),
    ('SEC01', 'BP01', ('SEC01-BP01', '')),
    ('10.18', '2', ('10.18-2', '')),
    ('Data Security and Privacy', 'DS.1', ('DS.1', '')),
    ('CC1.0 - Control Environment', 'CC1.1 - Demonstrates integrity', ('CC1.1', 'Demonstrates integrity')),
    ('FND01 Multi-account', 'FND01-BP01 Establish org', ('FND01-BP01', 'Establish org')),
])
def test_split_control_id(cat, sect, expected):
    assert Framework.splitControlId(cat, sect) == expected


def test_references_keep_only_web_links_and_plain_titles():
    Config.init()
    fw = Framework({'ec2': {'summary': {'c1': {
        'shortDesc': 'd', '__affectedResources': {'us-east-1': ['r1']},
        '__links': [htmlLink('javascript:alert(1)', 'x'), htmlLink('/local/page.html', 'y'),
                    htmlLink('https://e.com/?a=1&amp;b=2', '&lt;img src=x onerror=alert(1)&gt;<b>Doc</b>')]}}}})
    fw.map = {'metadata': {}, 'mapping': {'Main.': {'1': ['ec2.c1']}}}
    fw.generateMappingInformation()
    assert fw.controls[0]['references'] == [{'title': 'Doc', 'url': 'https://e.com/?a=1&b=2'}]


def test_check_of_unscanned_service_is_not_run():
    Config.init()
    fw = Framework({'ec2': {'summary': {}}})
    fw.map = {'metadata': {}, 'mapping': {'Main.': {'1': ['ec2.c1', 'rds.c2']}}}
    details = fw.generateMappingInformation()
    assert [c['status'] for c in fw.controls[0]['checks']] == ['pass', 'notRun']
    assert details[0][2] == fw.controls[0]['status'] == 1  # `details` logic unchanged


def test_irdai_titles_match_its_mapping():
    fw = _base('IRDAI')
    keys = [s for ss in fw.map['mapping'].values() for s in ss]
    assert list(fw.map['titles']) == keys
    fw.generateMappingInformation()
    assert fw.controls[0]['id'] == 'DS.1'
    assert fw.controls[0]['title'] == 'Encryption key management and rotation'


def test_length_check_status():
    Config.init()
    Config.set('cli_services', {})
    fw = Framework({})
    fw.map = {'metadata': {}, 'mapping': {'Main.': {'1': ['ec2.$length']}}}
    fw.generateMappingInformation()
    assert fw.controls[0]['checks'] == [{'service': 'ec2', 'check': '$length', 'status': 'fail'}]


def test_wafs2027_check_outcomes():
    from frameworks.WAFS2027.WAFS2027 import WAFS2027, CHECK_FAIL, CHECK_NOT_RUN
    Config.init()
    Config.set('_SS_PARAMS', {})
    fw = WAFS2027({})
    fw.readFile()
    cat, sect, m = _firstMappedCheck(fw)
    serv, check = m.split('.')
    fw.data = {serv: {'summary': {check: {'shortDesc': 'd', '__affectedResources': {},
                                          '__links': [htmlLink(URL1, 'A')]}}}}
    details = fw.generateMappingInformation()
    i = next(i for i, d in enumerate(details) if d[0] == cat and d[1] == sect)
    ctl = fw.controls[i]
    assert ctl['id'] == sect.split()[0] and ctl['title'] == sect.split(' ', 1)[1]
    statuses = {f"{c['service']}.{c['check']}": c['status'] for c in ctl['checks']}
    assert statuses[m] == CHECK_FAIL
    others = [s for k, s in statuses.items() if k != m and not k.endswith('$length')]
    assert all(s == CHECK_NOT_RUN for s in others)
    assert ctl['references'] == [{'title': 'A', 'url': URL1}]


def test_wafs_title_from_wa_tool():
    from frameworks.WAFS.WAFS import WAFS
    fw = WAFS.__new__(WAFS)
    Framework.__init__(fw, {})
    fw.ResultCache = {}
    fw.WATools = MagicMock(HASPERMISSION=True)
    fw.WATools.answerSets = {'01': ['sec_q1', 'Q title'], '01::01': ['choice', 'BP one title']}
    fw.map = {'metadata': {}, 'mapping': {'SEC01': {'BP01': [], 'BP02': []}}}
    fw.generateMappingInformation()
    assert [(c['id'], c['title']) for c in fw.controls] == [('SEC01-BP01', 'BP one title'), ('SEC01-BP02', '')]


def test_controls_json_serialisable():
    fw = _base('CIS')
    fw.generateMappingInformation()
    assert json.loads(json.dumps(fw.controls)) == fw.controls
