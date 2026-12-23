"""Characterization tests: main() runs its steps in a fixed order and prints
fixed lines. They pin today's behaviour so main() can be split into small
functions without changing what a run does.

Every AWS touch point is stubbed: sessions, STS, region lookup, the
CloudFormation audit marker stack, the scan pool, custom pages, output, zip.
"""
import json
import os
import sys

import botocore.exceptions
import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

import constants as _C  # noqa: E402
import main  # noqa: E402
from utils import AccountTargets, RunOptions, RunWorkspace, ScanRunner  # noqa: E402
import utils.ContentEnrichmentRunner as enrichmentRunner  # noqa: E402
from utils.Config import Config  # noqa: E402

ACCOUNT = '111122223333'
OTHER = '444455556666'


@pytest.fixture(autouse=True)
def _restoreConfig():
    cache = Config.retrieveAllCache()
    saved = dict(cache)
    yield
    cache.clear()
    cache.update(saved)


class Run:
    """What one main() call did, in order."""
    def __init__(self, tmp):
        self.tmp = tmp
        self.events = []
        self.sessions = []
        self.prepareArgs = []
        self.cfnDesc = []
        self.scanInputs = []
        self.poolProcesses = []
        self.regionFlags = []
        self.generated = []
        self.fallback = []
        self.roleCheckBoto = []

    def names(self):
        return [e[0] for e in self.events]


@pytest.fixture
def env(tmp_path, monkeypatch):
    run = Run(tmp_path)
    ev = run.events
    adminlte = tmp_path / 'adminlte' / 'aws'
    adminlte.mkdir(parents=True)
    (adminlte / '999999999999').mkdir()
    (adminlte / 'oldXX').mkdir()
    fork = tmp_path / '__fork'
    monkeypatch.setattr(_C, 'ROOT_DIR', str(tmp_path))
    monkeypatch.setattr(_C, 'ADMINLTE_ROOT_DIR', str(tmp_path / 'adminlte'))
    monkeypatch.setattr(_C, 'ADMINLTE_DIR', str(adminlte))
    monkeypatch.setattr(_C, 'FORK_DIR', str(fork))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(RunWorkspace, 'setup_logging', lambda: str(tmp_path / 'logs' / 'ssv2.log'))

    class Sess:
        def __init__(self, **k):
            self.kwargs = k
            run.sessions.append(k)
            ev.append(('session', k.get('aws_access_key_id', 'default')))
    monkeypatch.setattr(AccountTargets.boto3, 'Session', Sess)
    monkeypatch.setattr(AccountTargets.boto3.session, 'Session', Sess)

    def prepare(resume, manifest):
        run.prepareArgs.append((resume, manifest))
        ev.append(('checkpoint',))
    monkeypatch.setattr(ScanRunner.Checkpoint, 'prepareForRun', staticmethod(prepare))

    def prompt():
        ev.append(('regionPrompt',))
        return 'us-east-1,eu-west-1'
    monkeypatch.setattr(ScanRunner.AwsRegionSelector, 'prompt_for_region', staticmethod(prompt))

    def allRegions(flag):
        run.regionFlags.append(flag)
        ev.append(('allRegions', flag))
        return ['us-east-1', 'ap-southeast-1']
    monkeypatch.setattr(ScanRunner.AwsRegionSelector, 'get_all_enabled_regions', staticmethod(allRegions))

    def accountInfo(cfg):
        sess = Config.get('ssBoto')
        acct = sess.kwargs.get('aws_access_key_id', ACCOUNT)
        acct = ACCOUNT if acct == 'default' else acct
        Config.set('stsInfo', {'Account': acct, 'Arn': 'arn', 'UserId': 'u'})
        Config.set('HTML_ACCOUNT_FOLDER_FULLPATH', str(adminlte / acct))
        Config.set('HTML_ACCOUNT_FOLDER_PATH', str(adminlte / acct))
        ev.append(('accountInfo', acct, cfg['region']))
    monkeypatch.setattr(main.Config, 'setAccountInfo', staticmethod(accountInfo))

    monkeypatch.setattr(ScanRunner.CostExplorer, 'startLine', lambda services, cp: 'CE-LINE')

    import utils.ScanRoleCheck as src

    def roleCheck(ssBoto, acctInfo):
        run.roleCheckBoto.append(ssBoto)
        ev.append(('roleCheck', acctInfo['Account']))
        return {'ok': True}
    monkeypatch.setattr(src, 'runCheck', roleCheck)

    class Cfn:
        def __init__(self):
            ev.append(('cfnInit',))

        def boto3init(self, desc=None):
            run.cfnDesc.append(desc)
            ev.append(('cfnBoto3init', desc))

        def createStack(self):
            ev.append(('cfnCreateStack', Config.get('stsInfo')['Account']))
    monkeypatch.setattr(main, 'CfnTrail', Cfn)

    def scanByService(service, regions, filters):
        run.scanInputs.append((service, regions, filters))
        ev.append(('scan', service))
        os.makedirs(str(fork), exist_ok=True)
        with open(str(fork / (service + '.json')), 'w') as f:
            json.dump({'us-east-1': {}}, f)
        with open(str(fork / (service + '.stat.json')), 'w') as f:
            json.dump({'resources': 2, 'rules': 3, 'exceptions': 0, 'timespent': 1}, f)
    monkeypatch.setattr(main.Screener, 'scanByService', staticmethod(scanByService))

    class Pool:
        def __init__(self, processes):
            run.poolProcesses.append(processes)
            ev.append(('pool', processes))

        def starmap(self, fn, inputs):
            for i in inputs:
                fn(*i)

        def close(self):
            ev.append(('poolClose',))
    monkeypatch.setattr(ScanRunner, 'Pool', Pool)

    class CP:
        def __init__(self):
            ev.append(('customPageInit',))

        def getRegistrar(self):
            return []

        def resetOutput(self, service):
            pass

        def buildPage(self):
            ev.append(('customPageBuild',))

        def getCustomPageData(self):
            return {}
    monkeypatch.setattr(ScanRunner, 'CustomPage', CP)

    import utils.OutputGenerator as og

    class Gen:
        fail = False

        @staticmethod
        def hasCloudscapeBuild():
            return False

        def generate(self, contexts, regions, frameworks):
            run.generated.append((sorted(contexts), regions, frameworks))
            ev.append(('generate',))
            if Gen.fail:
                raise RuntimeError('boom')
    monkeypatch.setattr(og, 'OutputGenerator', Gen)
    run.Gen = Gen

    def fallback(contexts, hasGlobal, regions, uploadToS3):
        run.fallback.append((sorted(contexts), hasGlobal, regions, uploadToS3))
        ev.append(('fallback',))
    monkeypatch.setattr(main.Screener, 'generateScreenerOutput', staticmethod(fallback))

    def archive(name, fmt, root):
        ev.append(('zip', name, fmt, root))
    monkeypatch.setattr(RunWorkspace.shutil, 'make_archive', archive)
    run.adminlte = adminlte
    run.fork = fork
    return run


def _main(monkeypatch, *args):
    monkeypatch.setattr(sys, 'argv', ['main.py', *args])
    main.main()


FW = ['MSR', 'FTR', 'SSB', 'WAFS', 'CIS', 'NIST', 'RMiT', 'SPIP', 'RBI']
BASE = ('--regions', 'us-east-1', '--services', 'ec2,s3,iam,lambda')


def test_default_run_order_and_messages(env, monkeypatch, capsys):
    _main(monkeypatch, *BASE)
    out = capsys.readouterr().out

    assert env.names() == [
        'session', 'cfnInit', 'checkpoint', 'accountInfo', 'roleCheck',
        'cfnBoto3init', 'cfnCreateStack', 'pool',
        'scan', 'scan', 'scan', 'scan', 'poolClose',
        'customPageInit', 'customPageBuild', 'generate', 'zip',
    ]
    # iam first, s3 last, the rest in --services order.
    assert [s for s, _, _ in env.scanInputs] == ['iam', 'ec2', 'lambda', 's3']
    assert env.scanInputs[0][1] == ['us-east-1']
    assert env.poolProcesses == [4]
    assert env.cfnDesc == [None]
    assert env.events[-1] == ('zip', 'output', 'zip', str(env.tmp / 'adminlte'))
    assert env.sessions[0] == {'region_name': 'us-east-1'}
    assert env.events[3] == ('accountInfo', ACCOUNT, 'us-east-1')

    resume, manifest = env.prepareArgs[0]
    assert resume is None
    assert manifest['services'] == ['ec2', 'iam', 'lambda', 's3']  # manifest sorts
    assert manifest['regions'] == ['us-east-1']
    assert manifest['accounts'] == ['default']

    assert Config.get('REGIONS_SELECTED') == ['us-east-1']
    assert Config.get('PARAMS_REGION_ALL') is False
    assert Config.get('ListOfAccounts') == [ACCOUNT]
    assert Config.get('scanRoleCheck') == {'ok': True}
    assert Config.get('SCREENER-SUMMARY')['resources'] == 8
    assert Config.get('SCREENER-SUMMARY')['rules'] == 12
    assert Config.get('cli_regions') == ['us-east-1']
    assert Config.get('cli_frameworks') == FW
    assert sorted(Config.get('cli_services')) == ['ec2', 'iam', 'lambda', 's3']
    assert Config.get('custom_page_data') is False  # empty data is not stored
    assert Config.get('_SS_PARAMS')['crossAccounts'] is False
    assert Config.get('DEBUG') is False
    assert Config.get('disable_custom_pages') is False
    assert Config.get('content_enrichment_enabled') is False
    assert env.generated == [(['ec2', 'iam', 'lambda', 's3'], ['us-east-1'], FW)]
    assert env.fallback == []

    lines = out.splitlines()
    i = lines.index('Processing the following account id: ' + ACCOUNT)
    assert lines[i - 1] == lines[i + 1] == '=' * 49
    assert 'CE-LINE' in out
    assert 'Total Resources scanned: 8.00 | No. Rules executed: 12.00' in out
    assert 'Time consumed (seconds): ' in out
    assert 'Pages generated, download \033[1;42moutput.zip\033[0m to view' in out
    assert ('CloudShell user, you may use this path: \033[1;42m =====> \033[0m '
            + os.path.join(str(env.tmp), 'output.zip') + ' \033[1;42m <===== \033[0m') in out
    assert '=== Service Screener v2 - Scan Completed ===' in out
    assert 'Log saved to: ' + str(env.tmp / 'logs' / 'ssv2.log') in out
    assert '[info] Scan role check skipped' not in out

    # Old numeric account folders and *XX folders are cleared; slow log header written.
    assert not (env.adminlte / '999999999999').exists()
    assert not (env.adminlte / 'oldXX').exists()
    with open(str(env.adminlte / ACCOUNT / 'slow_checks.log')) as f:
        assert f.read().strip() == 'service,resource,check,duration_s'
    assert Config.get('slow_log_path') == str(env.adminlte / ACCOUNT / 'slow_checks.log')
    assert not (env.fork / 'tail.txt').exists()


def test_skip_role_check_skips_it(env, monkeypatch, capsys):
    _main(monkeypatch, *BASE, '--skip-role-check', '1')
    assert 'roleCheck' not in env.names()
    assert Config.get('scanRoleCheck') is None


def test_role_check_error_prints_info_and_goes_on(env, monkeypatch, capsys):
    import utils.ScanRoleCheck as src

    def broken(ssBoto, acctInfo):
        raise RuntimeError('x')
    monkeypatch.setattr(src, 'runCheck', broken)
    _main(monkeypatch, *BASE)
    assert '[info] Scan role check skipped (RuntimeError)' in capsys.readouterr().out
    assert Config.get('scanRoleCheck') is None
    assert 'generate' in env.names()


def test_ztestmode_skips_the_audit_marker_stack(env, monkeypatch):
    _main(monkeypatch, *BASE, '--ztestmode', '1')
    assert 'cfnBoto3init' not in env.names()
    assert 'cfnCreateStack' not in env.names()
    assert 'cfnInit' in env.names()


def test_mpe_id_goes_into_the_audit_marker(env, monkeypatch):
    _main(monkeypatch, *BASE, '--others', '{"mpe": {"id": "abc"}}')
    assert env.cfnDesc == [' --mpeid:abc']


@pytest.mark.parametrize('flag,want', [('1', True), ('0', False), ('true', True)])
def test_resume_flag_reaches_checkpoint(env, monkeypatch, flag, want):
    _main(monkeypatch, *BASE, '--resume', flag)
    assert env.prepareArgs[0][0] is want


def test_no_regions_prompts_once(env, monkeypatch, capsys):
    _main(monkeypatch, '--services', 's3')
    out = capsys.readouterr().out
    assert '--regions option is not present. Generating region list...' in out
    assert env.names()[:3] == ['session', 'cfnInit', 'regionPrompt']
    assert env.prepareArgs[0][1]['regions'] == ['eu-west-1', 'us-east-1']  # manifest sorts
    assert env.scanInputs == [('s3', ['us-east-1', 'eu-west-1'], False)]


def test_regions_all_asks_for_enabled_regions(env, monkeypatch):
    _main(monkeypatch, '--regions', 'ALL', '--services', 's3')
    assert env.regionFlags == [False]
    assert Config.get('PARAMS_REGION_ALL') is True
    assert Config.get('REGIONS_SELECTED') == ['us-east-1', 'ap-southeast-1']


def test_services_all_uses_default_list(env, monkeypatch, capsys):
    _main(monkeypatch, '--regions', 'us-east-1', '--services', 'all', '--sequential', '1')
    assert '--services ALL detected. Using full default services list.' in capsys.readouterr().out
    want = main.ArguParser.CLI_ARGUMENT_RULES['services']['default'].split(',')
    assert sorted(s for s, _, _ in env.scanInputs) == sorted(want)


def test_sequential_does_not_use_the_pool(env, monkeypatch):
    _main(monkeypatch, *BASE, '--sequential', '1')
    assert 'pool' not in env.names()
    assert [s for s, _, _ in env.scanInputs] == ['iam', 'ec2', 'lambda', 's3']


def test_flags_are_normalised(env, monkeypatch):
    _main(monkeypatch, *BASE, '--debug', '1', '--disable-custom-pages', '1',
          '--workerCounts', '2', '--frameworks', 'WAFS,MSR', '--tags', 'env=prod')
    assert Config.get('DEBUG') is True
    assert Config.get('disable_custom_pages') is True
    assert Config.get('custom_page_data') == {}
    assert 'customPageBuild' not in env.names()
    assert env.poolProcesses == ['2'] or env.poolProcesses == [2]
    assert Config.get('cli_frameworks') == ['WAFS', 'MSR']
    assert env.generated[0][2] == ['WAFS', 'MSR']
    filters = env.scanInputs[0][2]
    assert env.prepareArgs[0][1]['filters'] == (filters if isinstance(filters, list) else [filters])


def test_output_failure_falls_back_to_legacy(env, monkeypatch, capsys):
    env.Gen.fail = True
    _main(monkeypatch, *BASE)
    assert env.names()[-3:] == ['generate', 'fallback', 'zip']
    assert env.fallback == [(['ec2', 'iam', 'lambda', 's3'], True, ['us-east-1'], False)]


def test_fork_error_and_csv_move_into_the_account_folder(env, monkeypatch):
    real = main.Screener.scanByService

    def scanAndLeave(service, regions, filters):
        real(service, regions, filters)
        for name in ('error.txt', 'all.csv'):
            with open(str(env.fork / name), 'w') as f:
                f.write(name)
    monkeypatch.setattr(main.Screener, 'scanByService', staticmethod(scanAndLeave))
    _main(monkeypatch, '--regions', 'us-east-1', '--services', 's3')
    for name in ('error.txt', 'all.csv'):
        assert (env.adminlte / ACCOUNT / name).read_text() == name
        assert not (env.fork / name).exists()


def test_stale_fork_json_is_cleared_before_the_scan(env, monkeypatch):
    env.fork.mkdir()
    (env.fork / 'old.json').write_text('{}')
    (env.fork / 'old.stat.json').write_text('{"resources": 99, "rules": 0, "exceptions": 0, "timespent": 0}')
    (env.fork / 'keep.txt').write_text('x')
    _main(monkeypatch, '--regions', 'us-east-1', '--services', 's3')
    assert not (env.fork / 'old.json').exists()
    assert (env.fork / 'keep.txt').exists()
    assert Config.get('SCREENER-SUMMARY')['resources'] == 2


def _crossAccounts(monkeypatch, includeThis):
    class Validator:
        def checkIfNonDefaultRegionsInParams(self, regions): pass
        def setIamGlobalEndpointTokenVersion(self): pass
        def runValidation(self): pass
        def resetIamGlobalEndpointTokenVersion(self): pass
        def isValidated(self): return True
        def checkIfIncludeThisAccount(self): return includeThis
        def getCred(self): return {OTHER: {'aws_access_key_id': OTHER}}
    monkeypatch.setattr(AccountTargets, 'CrossAccountsValidator', Validator)


def test_cross_accounts_scans_each_account_in_turn(env, monkeypatch, capsys):
    _crossAccounts(monkeypatch, True)
    _main(monkeypatch, '--crossAccounts', '1', '--regions', 'ALL', '--services', 's3')
    out = capsys.readouterr().out
    names = env.names()

    assert names.count('checkpoint') == 1
    assert names.count('cfnCreateStack') == 2
    assert names.count('generate') == 2
    assert names.count('zip') == 1
    assert names[-1] == 'zip'
    assert [e for e in env.events if e[0] in ('cfnCreateStack', 'accountInfo')] == [
        ('accountInfo', ACCOUNT, 'us-east-1'), ('cfnCreateStack', ACCOUNT),
        ('accountInfo', OTHER, 'us-east-1'), ('cfnCreateStack', OTHER),
    ]
    # Region confirmation prompt only for the first account.
    assert env.regionFlags == [False, True]
    assert env.sessions[1] == {'aws_access_key_id': OTHER, 'region_name': 'us-east-1'}
    assert Config.get('ssBotoKwargs') == {'aws_access_key_id': OTHER, 'region_name': 'us-east-1'}
    assert Config.get('ListOfAccounts') == [ACCOUNT, OTHER]
    assert env.prepareArgs[0][1]['accounts'] == [OTHER, 'default']  # manifest sorts
    assert env.prepareArgs[0][1]['crossAccounts'] is True
    assert Config.get('_SS_PARAMS')['crossAccounts'] is True
    assert out.count('Processing the following account id: ') == 2
    assert env.roleCheckBoto[1].kwargs['aws_access_key_id'] == OTHER


def test_cross_accounts_without_this_account(env, monkeypatch):
    _crossAccounts(monkeypatch, False)
    _main(monkeypatch, '--crossAccounts', '1', '--regions', 'us-east-1', '--services', 's3')
    assert env.prepareArgs[0][1]['accounts'] == [OTHER]
    assert Config.get('ListOfAccounts') == [OTHER]
    assert env.names().count('cfnCreateStack') == 1


def test_no_credentials_at_region_lookup_exits_1(env, monkeypatch, capsys):
    def noCreds(flag):
        raise botocore.exceptions.NoCredentialsError()
    monkeypatch.setattr(ScanRunner.AwsRegionSelector, 'get_all_enabled_regions', staticmethod(noCreds))
    with pytest.raises(SystemExit) as e:
        _main(monkeypatch, '--regions', 'ALL', '--services', 's3')
    assert e.value.code == 1
    assert 'Error: no usable AWS credentials' in capsys.readouterr().err
    assert 'checkpoint' not in env.names()


def test_no_credentials_at_account_info_exits_before_the_marker(env, monkeypatch, capsys):
    def noCreds(cfg):
        raise botocore.exceptions.NoCredentialsError()
    monkeypatch.setattr(main.Config, 'setAccountInfo', staticmethod(noCreds))
    with pytest.raises(SystemExit) as e:
        _main(monkeypatch, *BASE)
    assert e.value.code == 1
    assert 'cfnCreateStack' not in env.names()
    assert 'scan' not in env.names()


def test_one_audit_marker_object_serves_every_account(env, monkeypatch):
    # CfnTrail caches its stack name, so one object means one name for all accounts.
    _crossAccounts(monkeypatch, True)
    made = []

    class Cfn:
        def __init__(self):
            made.append(self)

        def boto3init(self, desc=None):
            pass

        def createStack(self):
            env.events.append(('cfnCreateStack', id(self)))
    monkeypatch.setattr(main, 'CfnTrail', Cfn)
    _main(monkeypatch, '--crossAccounts', '1', '--regions', 'us-east-1', '--services', 's3')
    assert len(made) == 1
    assert [e[1] for e in env.events if e[0] == 'cfnCreateStack'] == [id(made[0])] * 2


@pytest.mark.parametrize('loaded', [True, False])
def test_suppress_file_is_loaded_after_config_init(env, monkeypatch, loaded):
    paths = []

    class Mgr:
        def load_suppressions(self, path):
            paths.append(path)
            return loaded
    monkeypatch.setattr(RunOptions, 'SuppressionsManager', Mgr)
    _main(monkeypatch, *BASE, '--suppress_file', 'supp.json')
    assert paths == ['supp.json']
    assert isinstance(Config.get('suppressions_manager'), Mgr) is loaded


def test_wrong_profile_exits_1_and_debug_reraises(env, monkeypatch, capsys):
    def badSession(**k):
        raise botocore.exceptions.ProfileNotFound(profile=k.get('profile_name'))
    monkeypatch.setattr(AccountTargets.boto3, 'Session', badSession)
    with pytest.raises(SystemExit) as e:
        _main(monkeypatch, *BASE, '--profile', 'nope')
    assert e.value.code == 1
    assert "Error: The config profile (nope) could not be found." in capsys.readouterr().err
    with pytest.raises(botocore.exceptions.ProfileNotFound):
        _main(monkeypatch, *BASE, '--profile', 'nope', '--debug', '1')


@pytest.mark.parametrize('flag, want', [(None, True), ('1', False)])
def test_content_enrichment_follows_the_ui_build_and_flag(env, monkeypatch, flag, want):
    seen = []
    monkeypatch.setattr(env.Gen, 'hasCloudscapeBuild', staticmethod(lambda: True))
    monkeypatch.setattr(enrichmentRunner, 'run_content_enrichment', lambda enable, cats, timeout, stat, ctx: seen.append((enable, cats, timeout)))
    args = BASE + (('--disable-content-enrichment', flag) if flag else ())
    _main(monkeypatch, *args)
    assert seen == [(want, 'security-reliability,ai-ml-genai,best-practices', 30)]
