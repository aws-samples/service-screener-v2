"""ECS ecsTaskDefinitionLogBlockingMode (Prowler ecs_task_definitions_logging_block_mode). No network."""
import os
import sys
from unittest.mock import MagicMock

import botocore.exceptions
import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Config import Config  # noqa: E402
from services.ecs.drivers.EcsTaskDefinition import EcsTaskDefinition  # noqa: E402

KEY = 'ecsTaskDefinitionLogBlockingMode'


@pytest.fixture(autouse=True)
def _fresh_scan():
    Config.init()
    yield
    Config.init()


def _ecs(mode=None, error=False):
    c = MagicMock()
    c.meta.region_name = 'us-east-1'
    if error:
        c.list_account_settings.side_effect = botocore.exceptions.ClientError(
            {'Error': {'Code': 'AccessDeniedException'}}, 'ListAccountSettings')
    else:
        c.list_account_settings.return_value = {'settings': [{'name': 'defaultLogDriverMode', 'value': mode}]}
    return c


def _td(*options):
    containers = []
    for i, opt in enumerate(options):
        c = {'name': f'c{i}'}
        if opt is not None:
            c['logConfiguration'] = {'logDriver': 'awslogs', 'options': opt}
        containers.append(c)
    return {'family': 'f', 'revision': 1, 'containerDefinitions': containers}


def _run(td, ecs=None):
    d = EcsTaskDefinition(td, None, None, False, ecs_client=ecs)
    d._checkEcsTaskDefinitionLogBlockingMode()
    return d.results


def test_explicit_blocking_flagged():
    assert _run(_td({'mode': 'blocking'}))[KEY][0] == -1


def test_explicit_non_blocking_clean():
    assert KEY not in _run(_td({'mode': 'non-blocking', 'max-buffer-size': '25m'}))


def test_unset_mode_account_default_blocking_flagged():
    r = _run(_td({'awslogs-group': 'g'}), _ecs('blocking'))
    assert r[KEY][0] == -1
    assert 'account default' in r[KEY][1]


def test_unset_mode_account_default_non_blocking_clean():
    assert KEY not in _run(_td({'awslogs-group': 'g'}), _ecs('non-blocking'))


def test_unset_mode_setting_unreadable_clean():
    assert KEY not in _run(_td({'awslogs-group': 'g'}), _ecs(error=True))


def test_no_log_driver_not_reported():
    ecs = _ecs('blocking')
    assert KEY not in _run(_td(None), ecs)
    ecs.list_account_settings.assert_not_called()


def test_account_setting_read_once():
    ecs = _ecs('non-blocking')
    for _ in range(3):
        _run(_td({}), ecs)
    assert ecs.list_account_settings.call_count == 1
