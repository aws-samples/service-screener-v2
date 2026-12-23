"""--scan-groups: utils/scan_groups.json names real services, and the CLI
resolves groups (foundation always on, union with --services, errors)."""
import json
import os
import sys

import pytest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
from utils.ArguParser import ArguParser  # noqa: E402
from utils.Config import Config  # noqa: E402

DEFAULT_SERVICES = ArguParser.CLI_ARGUMENT_RULES['services']['default'].split(',')


def _groups():
    with open(os.path.join(REPO, 'utils', 'scan_groups.json'), encoding='utf-8') as f:
        return json.load(f)


def _folder(service):
    return service + '_' if service in Config.KEYWORD_SERVICES else service


def _load(monkeypatch, *argv):
    monkeypatch.setattr(sys, 'argv', ['main.py', *argv])
    return ArguParser.Load()


@pytest.mark.parametrize('group', sorted(_groups()))
def test_group_lists_only_real_services(group):
    for service in _groups()[group]:
        assert service in DEFAULT_SERVICES, f'{group}: {service} is not a --services name'
        assert os.path.isdir(os.path.join(REPO, 'services', _folder(service))), \
            f'{group}: no services/{_folder(service)} folder'


def test_groups_have_no_duplicates_and_foundation_exists():
    groups = _groups()
    assert ArguParser.ALWAYS_GROUP in groups
    for name, members in groups.items():
        assert len(members) == len(set(members)), name


def test_no_scan_groups_keeps_full_default(monkeypatch):
    args = _load(monkeypatch, '--regions', 'us-east-1')
    assert args['services'] == ArguParser.CLI_ARGUMENT_RULES['services']['default']
    assert args['scan_groups'] is None


def test_services_alone_unchanged(monkeypatch):
    args = _load(monkeypatch, '--services', 'ec2,iam')
    assert args['services'] == 'ec2,iam'


def test_union_of_groups_plus_foundation(monkeypatch):
    groups = _groups()
    args = _load(monkeypatch, '--scan-groups', 'core,data')
    assert args['scan_groups'] == 'foundation,core,data'
    got = args['services'].split(',')
    assert len(got) == len(set(got))
    assert set(got) == set(groups['foundation'] + groups['core'] + groups['data'])


def test_overlap_is_deduplicated(monkeypatch):
    args = _load(monkeypatch, '--scan-groups', 'core,serverless,resilience,core')
    got = args['services'].split(',')
    assert len(got) == len(set(got))
    assert got.count('lambda') == 1 and got.count('route53') == 1
    assert args['scan_groups'] == 'foundation,core,serverless,resilience'


def test_union_with_services(monkeypatch):
    args = _load(monkeypatch, '--scan-groups', 'ai', '--services', 'ec2,bedrock')
    got = args['services'].split(',')
    assert set(got) == set(_groups()['foundation'] + ['bedrock', 'sagemaker', 'ec2'])
    assert len(got) == len(set(got))


def test_services_all_with_groups_is_everything(monkeypatch):
    args = _load(monkeypatch, '--scan-groups', 'ai', '--services', 'ALL')
    assert set(args['services'].split(',')) == set(DEFAULT_SERVICES)


def test_unknown_group_exits_nonzero_and_lists_groups(monkeypatch, capsys):
    with pytest.raises(SystemExit) as e:
        _load(monkeypatch, '--scan-groups', 'core,nope')
    assert e.value.code != 0
    err = capsys.readouterr().err
    assert 'nope' in err
    for name in _groups():
        assert name in err


def test_list_prints_groups_and_exits_zero(monkeypatch, capsys):
    with pytest.raises(SystemExit) as e:
        _load(monkeypatch, '--scan-groups', 'list')
    assert e.value.code == 0
    out = capsys.readouterr().out
    for name, members in _groups().items():
        assert name in out
        assert ','.join(members) in out


def test_spaces_and_case_are_ignored(monkeypatch):
    args = _load(monkeypatch, '--scan-groups', ' Core , DATA ')
    assert args['scan_groups'] == 'foundation,core,data'


@pytest.mark.parametrize('value', ['', ',', ' , '])
def test_empty_value_exits_2_not_full_scan(monkeypatch, capsys, value):
    with pytest.raises(SystemExit) as e:
        _load(monkeypatch, '--scan-groups', value)
    assert e.value.code == 2
    assert 'at least one group' in capsys.readouterr().err


def test_unknown_group_exit_code_is_2(monkeypatch):
    with pytest.raises(SystemExit) as e:
        _load(monkeypatch, '--scan-groups', 'Nope')
    assert e.value.code == 2


@pytest.mark.parametrize('value', ['LIST', 'core,list', 'list,nope'])
def test_list_anywhere_prints_groups(monkeypatch, capsys, value):
    with pytest.raises(SystemExit) as e:
        _load(monkeypatch, '--scan-groups', value)
    assert e.value.code == 0
    assert 'foundation' in capsys.readouterr().out


def test_explicit_services_case_does_not_duplicate(monkeypatch):
    args = _load(monkeypatch, '--scan-groups', 'ai', '--services', ' IAM ,EC2')
    got = args['services'].split(',')
    assert got.count('iam') == 1 and 'ec2' in got
    assert 'IAM' not in got and 'EC2' not in got


def test_lambda_uses_cli_name_not_folder(monkeypatch):
    got = _load(monkeypatch, '--scan-groups', 'serverless')['services'].split(',')
    assert 'lambda' in got and 'lambda_' not in got


def test_global_services_kept_by_their_groups(monkeypatch):
    got = _load(monkeypatch, '--scan-groups', 'core')['services'].split(',')
    for service in Config.GLOBAL_SERVICES:  # iam (foundation), cloudfront (core)
        assert service in got
