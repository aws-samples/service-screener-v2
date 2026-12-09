"""usecases/crossAccounts/crossAccountRoleCF.yml: the member-account role is scoped."""
import os

import pytest

# CI sets SSV2_REQUIRE_IAC_TESTS so a missing dependency fails instead of skipping
if os.environ.get('SSV2_REQUIRE_IAC_TESTS'):
    import yaml
else:
    yaml = pytest.importorskip('yaml')

PATH = os.path.join(os.path.dirname(__file__), '..', 'usecases', 'crossAccounts', 'crossAccountRoleCF.yml')


class _CfnLoader(yaml.SafeLoader):
    pass


# Read CloudFormation short tags (!Ref, !Sub) as plain strings
_CfnLoader.add_multi_constructor('!', lambda loader, suffix, node: loader.construct_scalar(node))


def _doc():
    with open(PATH) as f:
        loader = _CfnLoader(f)
        try:
            return loader.get_single_data()
        finally:
            loader.dispose()


def test_loader_refuses_python_object_tags():
    assert issubclass(_CfnLoader, yaml.SafeLoader)
    loader = _CfnLoader('!!python/object/apply:os.getcwd []')
    try:
        with pytest.raises(yaml.constructor.ConstructorError):
            loader.get_single_data()
    finally:
        loader.dispose()


def test_external_id_has_minimum_length_and_is_hidden():
    ext = _doc()['Parameters']['ExternalID']
    assert ext['MinLength'] >= 16
    assert ext['NoEcho'] is True


def test_inline_policies_have_no_star_resource():
    for pol in _doc()['Resources']['SSRoleExternalID']['Properties']['Policies']:
        for st in pol['PolicyDocument']['Statement']:
            assert st['Resource'].startswith('arn:aws:cloudformation:'), st
            assert st['Resource'].endswith(':stack/ssv2-*'), st
