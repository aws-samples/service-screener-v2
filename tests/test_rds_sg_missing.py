"""One unknown security group id used to fail the batched
describe_security_groups call and with it the whole RDS scan. The lookup now
retries that chunk per id and leaves out ids that are not found.
Real boto3 ec2 client in Stubber; no network calls.
"""
import os
import sys

import boto3
import pytest
from botocore.stub import Stubber

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from services.rds.Rds import Rds  # noqa: E402
from utils.Config import Config  # noqa: E402

REGION = 'us-east-1'
SG1, SG2, GONE = 'sg-0aaaaaaaaaaaaaaa1', 'sg-0bbbbbbbbbbbbbbb2', 'sg-0deaddeaddeaddead'


## Same class name as the real scanner (checkpoint key / rule prefix),
## without Service.__init__/__del__ side effects.
_NoDel = type('Rds', (Rds,), {'__del__': lambda self: None})


def _svc():
    s = _NoDel.__new__(_NoDel)
    s.ec2Client = boto3.client('ec2', region_name=REGION,
                               aws_access_key_id='x', aws_secret_access_key='x')
    return s


def _sg(gid):
    return {'GroupId': gid, 'GroupName': gid, 'IpPermissions': []}


def test_batch_call_used_when_all_ids_exist():
    s = _svc()
    st = Stubber(s.ec2Client)
    st.add_response('describe_security_groups', {'SecurityGroups': [_sg(SG1), _sg(SG2)]},
                    {'GroupIds': [SG1, SG2]})
    with st:
        out = s._describeSecurityGroups([SG1, SG2])
    assert sorted(out) == [SG1, SG2]
    st.assert_no_pending_responses()


def test_unknown_id_falls_back_per_id_and_keeps_the_others():
    s = _svc()
    st = Stubber(s.ec2Client)
    st.add_client_error('describe_security_groups', 'InvalidGroup.NotFound',
                        f"The security group '{GONE}' does not exist",
                        expected_params={'GroupIds': [SG1, GONE, SG2]})
    st.add_response('describe_security_groups', {'SecurityGroups': [_sg(SG1)]}, {'GroupIds': [SG1]})
    st.add_client_error('describe_security_groups', 'InvalidGroup.NotFound', 'gone',
                        expected_params={'GroupIds': [GONE]})
    st.add_response('describe_security_groups', {'SecurityGroups': [_sg(SG2)]}, {'GroupIds': [SG2]})
    with st:
        out = s._describeSecurityGroups([SG1, GONE, SG2])
    assert sorted(out) == [SG1, SG2]
    assert out[SG1]['GroupId'] == SG1
    st.assert_no_pending_responses()


def test_access_denied_is_not_retried_per_id():
    """Only an unknown id is retried one at a time; AccessDenied would fail
    the same way for every id, so the chunk is skipped after one call."""
    s = _svc()
    st = Stubber(s.ec2Client)
    st.add_client_error('describe_security_groups', 'UnauthorizedOperation', 'no',
                        expected_params={'GroupIds': [SG1, SG2]})
    with st:
        assert s._describeSecurityGroups([SG1, SG2]) == {}
    st.assert_no_pending_responses()


@pytest.fixture
def advSvc(tmp_path, monkeypatch):
    from utils.Checkpoint import Checkpoint
    monkeypatch.setattr(Checkpoint, 'CHECKPOINT_DIR', str(tmp_path / 'checkpoint'))
    monkeypatch.setattr(Checkpoint, '_cache', {})
    keys = ('Rds::rules', 'scanned_rds', 'sequential')
    saved = {k: Config.get(k, None) for k in keys}
    Config.set('Rds::rules', [])
    Config.set('scanned_rds', {'resources': 0, 'rules': 0, 'exceptions': 0})
    Config.set('sequential', True)
    yield _svc()
    for k, v in saved.items():
        Config.set(k, v)


def test_advise_returns_results_when_one_sg_is_gone(advSvc):
    """advise() still reports the found SG and the account-level result, and
    builds no RdsSecurityGroup for the missing id (that would call
    describe_security_groups again and raise)."""
    s = advSvc
    s.tags = []
    db = {'DBInstanceIdentifier': 'db1', 'Engine': 'not-a-real-engine',
          'VpcSecurityGroups': [{'VpcSecurityGroupId': SG1, 'Status': 'active'},
                                {'VpcSecurityGroupId': GONE, 'Status': 'active'}]}
    s.getResources = lambda: [db]
    s.getClusters = lambda: []
    s.getManualSnapshots = lambda: []
    s.secrets = []
    s.getSecrets = lambda: None
    s.setRDSChartData = lambda: None
    st = Stubber(s.ec2Client)
    st.add_client_error('describe_security_groups', 'InvalidGroup.NotFound', 'gone',
                        expected_params={'GroupIds': [SG1, GONE]})
    st.add_response('describe_security_groups', {'SecurityGroups': [_sg(SG1)]}, {'GroupIds': [SG1]})
    st.add_client_error('describe_security_groups', 'InvalidGroup.NotFound', 'gone',
                        expected_params={'GroupIds': [GONE]})
    with st:
        objs = s.advise()
    st.assert_no_pending_responses()
    assert 'RDS_SG::' + SG1 in objs
    assert 'RDS_SG::' + GONE not in objs
    assert 'SecretsRDS::General' in objs
