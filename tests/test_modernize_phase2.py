"""Modernize phase 2: the self-managed to managed track (selfManagedDataStoreOnEc2
findings split by engine, plus EC2LikelySelfManagedMessaging: SSM Inventory first,
security group ports as the 'Likely' fallback), Confirmed / Likely counts, and
Cost Optimization Hub savings on the Modernize page.

EC2 and SSM clients are real botocore clients wrapped by Stubber, pointed at an
unroutable loopback endpoint with dummy credentials: no request leaves the process.
"""
import json
import os

import botocore.session
import pytest
from botocore.stub import Stubber

from utils.Config import Config
from services.ec2.acctCache import acctKey
from services.ec2.drivers.Ec2SSM import (DATASTORE_MAX_RANGE, DATASTORE_PORTS, MESSAGING_MAX_RANGE,
                                         MESSAGING_PACKAGES, MESSAGING_PORTS, Ec2SSM, messagingPorts)
from utils.CustomPage.Pages.Modernize.Modernize import buildPathways, loadPathways, resourceKey, serviceDetails

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IID = 'i-0123456789abcdef0'


def _client(service='ec2'):
    return botocore.session.get_session().create_client(
        service, region_name='us-east-1', endpoint_url='https://127.0.0.1:1',
        aws_access_key_id='testing', aws_secret_access_key='testing')


@pytest.fixture(autouse=True)
def _account():
    Config.set('stsInfo', {'Account': '111111111111'})
    Config.set('__sharedMemo', None)
    Config.set(acctKey('ec2::allsgs::us-east-1'), None)
    yield
    Config.set('__sharedMemo', None)
    Config.set(acctKey('ec2::allsgs::us-east-1'), None)


def perm(lo, hi=None, proto='tcp', **src):
    p = {'IpProtocol': proto, 'IpRanges': src.get('IpRanges', [{'CidrIp': '10.0.0.0/16'}])}
    if proto != '-1':
        p['FromPort'] = lo
        p['ToPort'] = lo if hi is None else hi
    if 'UserIdGroupPairs' in src:
        p['UserIdGroupPairs'] = src['UserIdGroupPairs']
        p['IpRanges'] = []
    return p


def sg(gid, *perms):
    return {'GroupId': gid, 'GroupName': gid, 'IpPermissions': list(perms), 'IpPermissionsEgress': []}


# ------------------------------------------------------------ port mapping
def test_broker_ports_map_to_engines():
    hits = messagingPorts([sg('sg-1', perm(9092), perm(6379), perm(3306)),
                           sg('sg-2', perm(5672, UserIdGroupPairs=[{'GroupId': 'sg-app'}]))])
    # A rule from another security group (not a CIDR) still counts. Database
    # and cache ports are left to selfManagedDataStoreOnEc2.
    assert hits == ['Kafka 9092 (sg-1)', 'RabbitMQ 5672 (sg-2)']


def test_narrow_range_counts_wide_range_and_all_traffic_do_not():
    assert messagingPorts([sg('sg-1', perm(9092, 9094))]) == ['Kafka 9092 (sg-1)']
    assert messagingPorts([sg('sg-1', perm(9090, 9100))]) == ['Kafka 9092 (sg-1)']   # 10 ports: kept
    assert messagingPorts([sg('sg-1', perm(9000, 9100))]) == []   # same cut-off as selfManagedDataStoreOnEc2
    assert messagingPorts([sg('sg-1', perm(0, 65535))]) == []
    assert messagingPorts([sg('sg-1', perm(None, proto='-1'))]) == []
    assert messagingPorts([sg('sg-1', perm(9092, proto='udp'))]) == []
    assert messagingPorts([sg('sg-1', perm(22), perm(443))]) == []
    assert messagingPorts(None) == []


def test_messaging_ports_do_not_overlap_the_data_store_check():
    assert set(MESSAGING_PORTS) == {9092, 5672}
    assert not set(MESSAGING_PORTS) & set(DATASTORE_PORTS)
    assert MESSAGING_MAX_RANGE == DATASTORE_MAX_RANGE


# ------------------------------------------------------------ Ec2SSM messaging check
KEY = 'EC2LikelySelfManagedMessaging'
RUNNING = {'InstanceId': IID, 'State': {'Name': 'running'}}
INV = {'InstanceId': IID, 'TypeName': 'AWS:Application', 'MaxResults': 50}


def _ssm(managed=True, groups=None, ssm=None, ssmError=None):
    managedSet = None if ssmError else ({IID} if managed else set())
    return Ec2SSM(IID, managedSet, RUNNING, ssmError, {IID: 'Online'} if managed else {}, ssm,
                  {IID: 'Linux'}, groups)


def _inventory(stub, *names):
    stub.add_response('list_inventory_entries', {'TypeName': 'AWS:Application', 'InstanceId': IID,
                                                 'Entries': [{'Name': n} for n in names]}, INV)


def _messaging(obj):
    obj._checkEC2LikelySelfManagedMessaging()
    return obj.results.get(KEY)


BOTH = [sg('sg-1', perm(9092)), sg('sg-2', perm(5672))]


def test_inventory_package_found_is_confirmed():
    ssm = _client('ssm')
    with Stubber(ssm) as st:
        _inventory(st, 'bash', 'confluent-server', 'librdkafka')
        res = _messaging(_ssm(groups=BOTH, ssm=ssm))
        st.assert_no_pending_responses()
    # RabbitMQ 5672 is open but no RabbitMQ package: it is not named.
    assert res == [-1, 'Confirmed by SSM Inventory: Kafka (confluent-server); security group accepts Kafka 9092 (sg-1)']


def test_inventory_package_without_open_port_is_still_confirmed():
    ssm = _client('ssm')
    with Stubber(ssm) as st:
        _inventory(st, 'rabbitmq-server', 'kafka')
        res = _messaging(_ssm(groups=[sg('sg-1', perm(22))], ssm=ssm))
    assert res == [-1, 'Confirmed by SSM Inventory: Kafka (kafka), RabbitMQ (rabbitmq-server)']


def test_inventory_without_broker_package_does_not_flag_the_port():
    ssm = _client('ssm')
    with Stubber(ssm) as st:
        _inventory(st, 'nginx', 'haproxy', 'python3-kafka', 'rabbitmq-c', 'kafkacat')
        res = _messaging(_ssm(groups=BOTH, ssm=ssm))
    assert res[0] == 0 and 'shows no broker server package' in res[1]


def test_no_ssm_falls_back_to_likely_ports():
    assert _messaging(_ssm(managed=False, groups=BOTH)) == [
        -1, 'Likely, from security group ports only (instance not SSM-managed, no inventory): '
            'security group accepts Kafka 9092 (sg-1), RabbitMQ 5672 (sg-2)']
    res = _messaging(_ssm(groups=BOTH, ssmError='AccessDeniedException'))
    assert res[0] == -1 and res[1].startswith('Likely') and 'AccessDeniedException' in res[1]


@pytest.mark.parametrize('error', ['AccessDeniedException', 'InvalidInstanceId', 'ThrottlingException'])
def test_inventory_error_falls_back_to_likely_and_never_raises(error):
    ssm = _client('ssm')
    with Stubber(ssm) as st:
        st.add_client_error('list_inventory_entries', error, expected_params=INV)
        res = _messaging(_ssm(groups=[sg('sg-1', perm(9092))], ssm=ssm))
    assert res == [-1, f'Likely, from security group ports only (inventory not readable ({error})): '
                       'security group accepts Kafka 9092 (sg-1)']


def test_inventory_not_collected_falls_back_to_likely():
    ssm = _client('ssm')
    with Stubber(ssm) as st:
        _inventory(st)
        res = _messaging(_ssm(groups=[sg('sg-1', perm(5672))], ssm=ssm))
    assert res[0] == -1 and res[1].startswith('Likely') and 'AWS:Application inventory not collected' in res[1]


def test_connection_error_falls_back_to_likely():
    class Broken:
        def list_inventory_entries(self, **kw):
            raise botocore.exceptions.EndpointConnectionError(endpoint_url='https://ssm')
    res = _messaging(_ssm(groups=[sg('sg-1', perm(9092))], ssm=Broken()))
    assert res[0] == -1 and 'EndpointConnectionError' in res[1]


def test_no_ports_and_no_inventory_gives_no_finding():
    assert _messaging(_ssm(managed=False, groups=[sg('sg-1', perm(3306))])) is None
    assert _messaging(_ssm(managed=False, groups=None)) is None   # unreadable groups


def test_both_checks_share_one_inventory_read():
    ssm = _client('ssm')
    with Stubber(ssm) as st:
        _inventory(st, 'kafka', 'mysql-server')   # one response only: a second call would fail
        obj = _ssm(groups=[sg('sg-1', perm(9092), perm(3306))], ssm=ssm)
        obj._checkSelfManagedDataStoreOnEc2()
        obj._checkEC2LikelySelfManagedMessaging()
        st.assert_no_pending_responses()
    assert obj.results['selfManagedDataStoreOnEc2'][1].startswith('Data store server package(s) installed: mysql-server')
    assert obj.results[KEY][1].startswith('Confirmed by SSM Inventory: Kafka (kafka)')


def test_inventory_pages_are_all_read():
    ssm = _client('ssm')
    with Stubber(ssm) as st:
        st.add_response('list_inventory_entries', {'TypeName': 'AWS:Application', 'InstanceId': IID,
                                                   'Entries': [{'Name': 'bash'}], 'NextToken': 't1'}, INV)
        st.add_response('list_inventory_entries', {'TypeName': 'AWS:Application', 'InstanceId': IID,
                                                   'Entries': [{'Name': 'kafka_2.13'}]}, dict(INV, NextToken='t1'))
        res = _messaging(_ssm(groups=[sg('sg-1', perm(22))], ssm=ssm))
        st.assert_no_pending_responses()
    assert res == [-1, 'Confirmed by SSM Inventory: Kafka (kafka_2.13)']


@pytest.mark.parametrize('name, engine', [
    ('kafka', 'Kafka'), ('Kafka-Server', 'Kafka'), ('confluent-server', 'Kafka'), ('confluent-kafka-2.12', 'Kafka'),
    ('confluent-platform', 'Kafka'), ('rabbitmq-server', 'RabbitMQ'), ('RabbitMQ Server 3.12.0', 'RabbitMQ'),
    ('kafka_2.13', 'Kafka'), ('kafka_2.13-3.6.0', 'Kafka'), ('apache-kafka', 'Kafka'),
    ('confluent-kafka-server', 'Kafka'), ('confluent-community-2.13', 'Kafka'),
    ('librdkafka', None), ('python3-kafka', None), ('kafkacat', None), ('confluent-kafka-python', None),
    ('librdkafka1', None), ('librdkafka-devel', None), ('kcat', None), ('kafka-python', None),
    ('confluent-librdkafka', None), ('confluent-schema-registry', None), ('kafka-clients', None),
    ('rabbitmq-c', None), ('amqp-tools', None), ('librabbitmq4', None), ('python3-pika', None)])
def test_broker_package_names(name, engine):
    got = [e for e, pats in MESSAGING_PACKAGES.items() if any(p.search(name.lower()) for p in pats)]
    assert got == ([engine] if engine else [])


def test_reporter_and_pathways_cover_the_managed_track():
    with open(os.path.join(ROOT, 'services', 'ec2', 'ec2.reporter.json'), encoding='utf-8') as f:
        rep = json.load(f)
    methods = {m[6:].lower() for m in dir(Ec2SSM) if m.startswith('_check')}
    assert [k for k in rep if k.startswith('EC2LikelySelfManaged')] == ['EC2LikelySelfManagedMessaging']
    assert rep['EC2LikelySelfManagedMessaging']['criticality'] == 'I'
    assert 'ec2likelyselfmanagedmessaging' in methods   # --rules filter matches the method name
    track = {t['id']: t for t in loadPathways()['tracks']}['managed']
    assert {p['rule'] for p in track['pathways']} == {'selfManagedDataStoreOnEc2', 'EC2LikelySelfManagedMessaging'}
    assert all(p.get('likely') is True and p.get('match') for p in track['pathways'])
    # Every engine name the data store check writes maps to exactly one pathway.
    store = [p for p in track['pathways'] if p['rule'] == 'selfManagedDataStoreOnEc2']
    for name in DATASTORE_PORTS.values():
        assert sum(any(w in name.lower() for w in p['match']) for p in store) == 1, name


# ------------------------------------------------------------ engine split ('match')
def _ssmFinding(text, iid=IID):
    return {'us-east-1': {f'SSM::{iid}': {'selfManagedDataStoreOnEc2': text}}}


def test_data_store_finding_maps_to_its_engine_pathway():
    detail = {'us-east-1': {
        'SSM::i-1': {'selfManagedDataStoreOnEc2': 'Security group opens data store port(s) MySQL/MariaDB 3306 (sg-1) '
                                                  '(port heuristic; instance not SSM-managed, no inventory)'},
        'SSM::i-2': {'selfManagedDataStoreOnEc2': 'Data store server package(s) installed: redis'},
        'SSM::i-3': {'selfManagedDataStoreOnEc2': 'Security group opens data store port(s) Redis/Valkey 6379 (sg-1), '
                                                  'SQL Server 1433 (sg-1) (port heuristic; instance not SSM-managed, no inventory)'},
        'EC2::i-4': {'EC2Graviton': 'x'},
    }}
    result = buildPathways([], loadPathways(), details={'ec2': detail})
    p = _pathways(result)
    assert p['ec2-db-to-rds']['count'] == 2 and p['ec2-db-to-rds']['check'] == 'selfManagedDataStoreOnEc2'
    assert p['ec2-cache-to-elasticache']['count'] == 2
    assert 'ec2-mongo-to-docdb' not in p
    assert {t['id'] for t in result['tracks']} == {'managed'}


def test_confirmed_counts_inventory_evidence_per_engine():
    detail = {'us-east-1': {
        'SSM::i-1': {'EC2LikelySelfManagedMessaging': 'Confirmed by SSM Inventory: Kafka (kafka); security group accepts Kafka 9092 (sg-1)',
                     'selfManagedDataStoreOnEc2': 'Data store server package(s) installed: redis; '
                                                  'security group opens MySQL/MariaDB 3306 (sg-1)'},
        'SSM::i-2': {'EC2LikelySelfManagedMessaging': 'Likely, from security group ports only (instance not SSM-managed, '
                                                      'no inventory): security group accepts Kafka 9092 (sg-1), RabbitMQ 5672 (sg-1)',
                     'selfManagedDataStoreOnEc2': {'value': 'Data store server package(s) installed: mysql-server', 'shortDesc': 'x'}},
    }}
    p = _pathways(buildPathways([], loadPathways(), details={'ec2': detail}))
    assert (p['ec2-kafka-to-msk']['count'], p['ec2-kafka-to-msk']['confirmed']) == (2, 1)
    assert (p['ec2-rabbitmq-to-amazonmq']['count'], p['ec2-rabbitmq-to-amazonmq']['confirmed']) == (1, 0)
    assert (p['ec2-cache-to-elasticache']['count'], p['ec2-cache-to-elasticache']['confirmed']) == (1, 1)
    # i-1 has MySQL by port only (after the ';'); i-2 has it in inventory.
    assert (p['ec2-db-to-rds']['count'], p['ec2-db-to-rds']['confirmed']) == (2, 1)


def test_real_messaging_text_maps_to_badges():
    ssm = _client('ssm')
    with Stubber(ssm) as st:
        _inventory(st, 'rabbitmq-server')
        confirmed = _messaging(_ssm(groups=BOTH, ssm=ssm))[1]
    likely = _messaging(_ssm(managed=False, groups=BOTH))[1]
    detail = {'us-east-1': {'SSM::i-1': {KEY: confirmed}, 'SSM::i-2': {KEY: likely}}}
    p = _pathways(buildPathways([], loadPathways(), details={'ec2': detail}))
    assert (p['ec2-rabbitmq-to-amazonmq']['count'], p['ec2-rabbitmq-to-amazonmq']['confirmed']) == (2, 1)
    assert (p['ec2-kafka-to-msk']['count'], p['ec2-kafka-to-msk']['confirmed']) == (1, 0)


def test_enriched_detail_matches_the_value_not_the_short_description():
    # The report adds shortDesc to each detail entry; 'RabbitMQ' in the
    # short description must not count as a RabbitMQ broker.
    detail = {'us-east-1': {f'EC2::{IID}': {'EC2LikelySelfManagedMessaging': {
        'criticality': 'I', 'shortDesc': 'Likely self-managed Kafka / RabbitMQ on EC2',
        'value': 'Security group accepts Kafka 9092 (sg-1)'}}}}
    p = _pathways(buildPathways([], loadPathways(), details={'ec2': detail}))
    assert p['ec2-kafka-to-msk']['count'] == 1
    assert 'ec2-rabbitmq-to-amazonmq' not in p


def test_match_pathways_need_details():
    findings = [row('selfManagedDataStoreOnEc2', 'SSM::i-1')]
    assert buildPathways(findings, loadPathways()) == {'tracks': [], 'total': 0}


def test_match_pathway_savings_use_the_instance_id():
    coh = {'recommendations': [rec('r1', 9.0, 'arn:aws:ec2:us-east-1:111111111111:instance/' + IID)]}
    result = buildPathways([], loadPathways(), coh, details={'ec2': _ssmFinding('Kafka 9092')})
    assert result['tracks'] == []   # 'kafka' is matched on the messaging check only
    details = {'ec2': {'us-east-1': {f'EC2::{IID}': {'EC2LikelySelfManagedMessaging': 'Security group accepts Kafka 9092 (sg-1)'},
                                     f'SSM::{IID}': {'selfManagedDataStoreOnEc2': 'MongoDB 27017 (sg-1)'}}}}
    result = buildPathways([], loadPathways(), coh, details=details)
    p = _pathways(result)
    assert p['ec2-kafka-to-msk']['savings'] == 9.0 and p['ec2-mongo-to-docdb']['savings'] == 9.0
    assert result['savings'] == 9.0


def test_service_details_reads_the_scan_results():
    api = {'ec2': {'summary': {}, 'detail': _ssmFinding('x')}, 'customPage_coh': {'recommendations': []}, '__metadata': 1}
    assert serviceDetails(api) == {'ec2': _ssmFinding('x')}
    assert serviceDetails(None) == {}


def test_basic_custom_page_fallback_uses_details():
    from Screener import Screener
    detail = _ssmFinding('Security group opens data store port(s) PostgreSQL 5432 (sg-1) (port heuristic)')
    api = {'ec2': {'summary': {'selfManagedDataStoreOnEc2': {
        'criticality': 'L', '__categoryMain': 'S', 'shortDesc': 'x',
        '__affectedResources': {'us-east-1': [f'SSM::{IID}']}}}, 'detail': detail}}
    data = Screener.generateBasicCustomPageData(api)['customPage_modernize']
    assert _pathways(data)['ec2-db-to-rds']['count'] == 1


# ------------------------------------------------------------ COH savings
def row(check, resource, service='EC2', status='New'):
    return {'service': service, 'Region': 'us-east-1', 'Check': check, 'Type': 'Cost',
            'ResourceID': resource, 'Severity': 'Low', 'Status': status}


def rec(rid, amount, *resources):
    return {'id': rid, 'source': 'coh', 'monthly_savings': amount,
            'affected_resources': [{'id': r, 'arn': r} for r in resources]}


MODEL = {'tracks': [
    {'id': 'graviton', 'name': 'Graviton', 'pathways': [
        {'id': 'ec2-g', 'name': 'EC2 to Graviton', 'service': 'ec2', 'rule': 'EC2Graviton', 'target': 'G', 'why': 'w'},
        {'id': 'ec2-n', 'name': 'EC2 new gen', 'service': 'ec2', 'rule': 'EC2NewGen', 'target': 'N', 'why': 'w'}]},
    {'id': 'managed', 'name': 'Managed', 'pathways': [
        {'id': 'cache', 'name': 'Redis', 'service': 'ec2', 'rule': 'EC2LikelySelfManagedMessaging', 'likely': True,
         'target': 'ElastiCache', 'why': 'w'}]},
]}


def _pathways(result):
    return {p['id']: p for t in result['tracks'] for p in t['pathways']}


def test_resource_key_normalises_ids():
    assert resourceKey('EC2::i-1') == 'i-1'
    assert resourceKey('arn:aws:ec2:us-east-1:111111111111:instance/i-1') == 'i-1'
    assert resourceKey('i-1') == 'i-1'
    assert resourceKey(None) == ''


def test_savings_match_resources_and_count_each_recommendation_once():
    findings = [row('EC2Graviton', 'EC2::i-1'), row('EC2Graviton', 'EC2::i-2'),
                row('EC2NewGen', 'EC2::i-1'), row('EC2LikelySelfManagedMessaging', 'EC2::i-3'),
                row('EC2Graviton', 'EC2::i-9', status='Suppressed')]
    coh = {'recommendations': [
        rec('r1', 40.0, 'arn:aws:ec2:us-east-1:111111111111:instance/i-1'),
        rec('r2', 10.5, 'i-2'),
        rec('r3', 7.25, 'i-3'),
        rec('r9', 99.0, 'i-9'),        # only a suppressed row: not counted
        rec('r0', 0, 'i-1'),           # no savings: ignored
        {'id': 'sp', 'monthly_savings': 500.0, 'affected_resources': []},   # Savings Plan: no resource
    ]}
    result = buildPathways(findings, MODEL, coh)
    p = _pathways(result)
    assert p['ec2-g']['savings'] == 50.5
    assert p['ec2-n']['savings'] == 40.0
    assert p['cache']['savings'] == 7.25 and p['cache']['likely'] is True
    tracks = {t['id']: t for t in result['tracks']}
    assert tracks['graviton']['savings'] == 50.5   # r1 is on two pathways, counted once
    assert tracks['managed']['savings'] == 7.25
    assert result['savings'] == 57.75


@pytest.mark.parametrize('coh', [None, {}, {'recommendations': []}, {'error': 'x'}, 'junk',
                                 {'recommendations': ['junk', {'monthly_savings': 'NaN'}, None]},
                                 {'recommendations': [rec('r1', 5.0, 'i-other')]}])
def test_no_or_unmatched_coh_data_adds_no_savings_keys(coh):
    result = buildPathways([row('EC2Graviton', 'EC2::i-1')], MODEL, coh)
    assert 'savings' not in result
    assert all('savings' not in t for t in result['tracks'])
    assert _pathways(result)['ec2-g'] == {'id': 'ec2-g', 'name': 'EC2 to Graviton', 'service': 'EC2',
                                          'check': 'EC2Graviton', 'count': 1, 'target': 'G', 'why': 'w'}


def test_output_generator_passes_coh_to_modernize():
    from utils.OutputGenerator import OutputGenerator
    og = OutputGenerator.__new__(OutputGenerator)
    data = og._extract_modernize({'findings': [row('EC2Graviton', 'EC2::i-1')]},
                                 {'recommendations': [rec('r1', 12.0, 'i-1')]},
                                 {'ec2': {'detail': _ssmFinding('Redis/Valkey 6379 (sg-1)', 'i-1')}})
    assert _pathways(data)['ec2-graviton']['savings'] == 12.0
    assert _pathways(data)['ec2-cache-to-elasticache']['savings'] == 12.0
    assert data['savings'] == 12.0


# ------------------------------------------------------------ wording pinned to Ec2SSM
def _storeText(obj):
    obj._checkSelfManagedDataStoreOnEc2()
    return obj.results['selfManagedDataStoreOnEc2']


def test_real_data_store_text_without_ssm_splits_by_engine():
    """SSM not set up (instance not managed): selfManagedDataStoreOnEc2 still
    flags on ports, and its real text lands on the right pathways."""
    from services.ec2.drivers.Ec2SSM import Ec2SSM
    group = sg('sg-1', perm(3306), perm(6379), perm(27017))
    res = _storeText(Ec2SSM(IID, set(), {'InstanceId': IID, 'State': {'Name': 'running'}},
                            None, {}, None, {}, [group]))
    assert res[0] == -1
    p = _pathways(buildPathways([], loadPathways(), details={'ec2': _ssmFinding(res[1])}))
    assert {k: v['count'] for k, v in p.items()} == {
        'ec2-db-to-rds': 1, 'ec2-cache-to-elasticache': 1, 'ec2-mongo-to-docdb': 1}


def test_every_data_store_package_maps_to_one_pathway():
    """A sample name for each DATASTORE_PACKAGES pattern, as SSM Inventory reports it."""
    from services.ec2.drivers.Ec2SSM import DATASTORE_PACKAGES
    samples = ['mysql-server', 'MariaDB-server', 'percona-server-server', 'postgresql15-server',
               'postgresql-16', 'redis6', 'redis-server', 'valkey', 'mongodb-org-server', 'memcached',
               'cassandra', 'elasticsearch', 'opensearch', 'oracle-database-ee-19c',
               'Microsoft SQL Server 2019 (64-bit)']
    for pattern in DATASTORE_PACKAGES:
        assert any(pattern.search(s.lower()) for s in samples), pattern.pattern
    store = [p for p in {t['id']: t for t in loadPathways()['tracks']}['managed']['pathways']
             if p['rule'] == 'selfManagedDataStoreOnEc2']
    for s in samples:
        text = 'Data store server package(s) installed: ' + s
        assert sum(any(w in text.lower() for w in p['match']) for p in store) == 1, s


@pytest.mark.parametrize('value', [None, 42, ['MySQL 3306'], {'value': None}, {}, 'CouchDB 5984 (sg-1)'])
def test_odd_or_unknown_detail_values_are_ignored(value):
    detail = {'us-east-1': {f'SSM::{IID}': {'selfManagedDataStoreOnEc2': value}, 'junk': None}, 'bad': []}
    result = buildPathways([], loadPathways(), details={'ec2': detail, 'rds': None})
    p = _pathways(result)
    # Only the list form still carries an engine word; nothing crashes.
    assert set(p) <= {'ec2-db-to-rds'}
