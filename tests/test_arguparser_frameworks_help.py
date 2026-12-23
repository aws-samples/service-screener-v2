"""--frameworks help must list every framework folder, so the CLI help does not drift."""
import os

from utils.ArguParser import ArguParser

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _framework_names():
    base = os.path.join(ROOT, 'frameworks')
    return sorted(
        d for d in os.listdir(base)
        if os.path.isfile(os.path.join(base, d, 'map.json'))
    )


def test_frameworks_help_lists_every_framework():
    rule = ArguParser.CLI_ARGUMENT_RULES['frameworks']
    listed = rule['help'].split(': ', 1)[1].split(' ', 1)[0].split(',')
    assert listed == _framework_names()


def test_frameworks_default_is_subset_of_listed():
    rule = ArguParser.CLI_ARGUMENT_RULES['frameworks']
    assert set(rule['default'].split(',')) <= set(_framework_names())
