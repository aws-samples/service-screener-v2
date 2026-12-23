"""main.py calls AwsRegionSelector methods with arguments they accept.

Without --regions, main.py called prompt_for_region(flag), but
prompt_for_region() takes no arguments, so the CLI raised TypeError
instead of asking for regions.
"""
import ast
import inspect
import os
import sys

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
from utils.AwsRegionSelector import AwsRegionSelector  # noqa: E402


def _selector_calls():
    with open(os.path.join(REPO, 'utils', 'ScanRunner.py'), encoding='utf-8') as f:
        tree = ast.parse(f.read())
    for node in ast.walk(tree):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == 'AwsRegionSelector'):
            yield node


def test_main_calls_region_selector_with_valid_arguments():
    calls = list(_selector_calls())
    assert any(c.func.attr == 'prompt_for_region' for c in calls)
    for call in calls:
        sig = inspect.signature(getattr(AwsRegionSelector, call.func.attr))
        args = [None] * len(call.args)
        kwargs = {k.arg: None for k in call.keywords}
        sig.bind(*args, **kwargs)  # TypeError here is the bug


def test_prompt_for_region_returns_the_chosen_regions(monkeypatch):
    monkeypatch.setattr(AwsRegionSelector, 'get_all_enabled_regions',
                        staticmethod(lambda minimal=False: ['us-east-1', 'eu-west-1']))
    monkeypatch.setattr('builtins.input', lambda prompt='': 'us-east-1, eu-west-1')
    assert AwsRegionSelector.prompt_for_region() == 'us-east-1,eu-west-1'
