"""Scheduler NAT mode cost in deploy.sh: a reminder only, never a prompt.

The cost is confirmed at cdk synth/deploy (tests/test_scheduler_network.py), because
cdk deploy creates the NAT gateway before deploy.sh runs. Default and SUBNET_IDS modes
print nothing about NAT.

deploy.sh runs against the stub `aws` from test_scheduler_config_lists.py. No AWS calls.
"""
import os
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from test_scheduler_config_lists import DEPLOY, STUB_AWS  # noqa: E402

REMINDER = 'Reminder: NAT mode (SSV2_NETWORK=nat) costs about $36/month in us-east-1'


def _run(tmp_path, **env):
    if shutil.which('bash') is None:
        pytest.skip('needs bash')
    (tmp_path / 'aws').write_text(STUB_AWS)
    (tmp_path / 'aws').chmod(0o755)
    run_env = {'PATH': '%s:%s' % (tmp_path, os.environ['PATH']),
               'PUT_ITEM_OUT': str(tmp_path / 'item.json'),
               'NAME': 'cfg', 'FREQUENCY': 'cron(1 9 * * ? *)', 'CROSSACCOUNTS': '',
               'REGIONS': 'us-east-1', 'SERVICES': 'ec2', 'EMAIL_LIST': 'a@example.com'}
    run_env.update(env)
    # No terminal on stdin: a prompt here would hang or fail, so this also proves there is none
    proc = subprocess.run(['bash', DEPLOY], env=run_env, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=60, cwd=tmp_path)
    return proc.returncode, proc.stdout + proc.stderr


@pytest.mark.parametrize('mode', ['nat', 'NAT', ' nat '])
def test_nat_reminds_and_continues(tmp_path, mode):
    # The stack trims and lowercases SSV2_NETWORK, so deploy.sh must too
    rc, out = _run(tmp_path, SSV2_NETWORK=mode)
    assert rc == 0, out
    assert REMINDER in out
    assert '$32/month' in out and '$3.60/month' in out and '$0.045 per GB' in out
    assert '(y/N)' not in out
    assert (tmp_path / 'item.json').exists()


@pytest.mark.parametrize('env', [{}, {'SSV2_NETWORK': 'public'},
                                 {'SUBNET_IDS': 'subnet-0123456789abcdef0', 'VPC_ID': 'vpc-0123'}])
def test_other_modes_no_nat_text(tmp_path, env):
    rc, out = _run(tmp_path, **env)
    assert rc == 0, out
    assert 'NAT mode' not in out
    assert (tmp_path / 'item.json').exists()
