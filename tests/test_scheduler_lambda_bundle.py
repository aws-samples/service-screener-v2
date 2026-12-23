"""Scheduler stack: the result-processor Lambda asset carries its requirements (openpyxl).

Synthesizes the stack with Lambda bundling on, so pip downloads openpyxl (needs network).
Needs aws-cdk-lib (usecases/scheduler/src/infra/requirements.txt); skipped without it,
except when SSV2_REQUIRE_IAC_TESTS is set (CI), where a missing dependency fails.
"""
import os
import subprocess  # nosec B404
import sys

import pytest

if os.environ.get('SSV2_REQUIRE_IAC_TESTS'):
    import aws_cdk as cdk
    import aws_solutions_constructs.aws_eventbridge_lambda  # noqa: F401
else:
    cdk = pytest.importorskip("aws_cdk")
    pytest.importorskip("aws_solutions_constructs.aws_eventbridge_lambda")

INFRA = os.path.join(os.path.dirname(__file__), '..', 'usecases', 'scheduler', 'src', 'infra')
sys.path.insert(0, INFRA)

from service_screener_automation import service_screener_automation_stack as ssa  # noqa: E402

SHA = '0123456789abcdef0123456789abcdef01234567'


@pytest.fixture(scope='module')
def asset(tmp_path_factory):
    """Directory of the ScreenerResultsProcessor code asset after a real synth."""
    out = str(tmp_path_factory.mktemp('cdk.out'))
    with pytest.MonkeyPatch.context() as mp:
        mp.setenv('BUCKET_NAME', 'unit-test-bucket')
        mp.setenv('SSV2_REF', SHA)
        for k in ('SCREENER_IMAGE', 'CROSS_ACCOUNT_ROLE_NAMES', 'SSV2_REPO', 'SSV2_NETWORK'):
            mp.delenv(k, raising=False)
        app = cdk.App(outdir=out)
        ssa.ServiceScreenerAutomationStack(app, 'T', env=cdk.Environment(account='111122223333', region='us-east-1'))
        tpl = app.synth().get_stack_by_name('T').template
    keys = [r['Properties']['Code']['S3Key'] for lid, r in tpl['Resources'].items()
            if r['Type'] == 'AWS::Lambda::Function' and lid.startswith('ScreenerResultsProcessor')]
    assert len(keys) == 1
    return os.path.join(out, 'asset.' + keys[0].split('.')[0])


def test_asset_has_handler_and_openpyxl(asset):
    names = os.listdir(asset)
    assert 'resultProcesser.py' in names
    assert 'openpyxl' in names and 'et_xmlfile' in names
    # Wheels for the Lambda's Python, not this one
    assert any(n.startswith('openpyxl-') and n.endswith('.dist-info') for n in names)
    assert not [d for d, _, _ in os.walk(asset) if os.path.basename(d) == '__pycache__']


def test_handler_imports_openpyxl_from_asset(asset):
    # Fresh interpreter with the asset first on sys.path, as /var/task is in Lambda
    code = ('import sys; sys.path.insert(0, sys.argv[1]); import resultProcesser, openpyxl; '
            'print(openpyxl.__file__); assert callable(resultProcesser.lambda_handler)')
    env = dict(os.environ, SSV2_SNSARN_PREFIX='Screener')
    res = subprocess.run([sys.executable, '-c', code, asset], capture_output=True, text=True,  # nosec B603
                         env=env, cwd=os.path.dirname(asset), check=False)
    assert res.returncode == 0, res.stderr
    assert os.path.realpath(res.stdout.strip()).startswith(os.path.realpath(asset) + os.sep)


def test_local_bundling_reports_pip_failure(tmp_path):
    # No requirements.txt: pip fails, try_bundle returns False so CDK falls back to Docker
    src = tmp_path / 'src'
    src.mkdir()
    (src / 'index.py').write_text('x = 1\n')
    out = tmp_path / 'out'
    out.mkdir()
    assert ssa.PipLocalBundling(str(src), '3.12').try_bundle(str(out), None) is False
    assert (out / 'index.py').exists()
