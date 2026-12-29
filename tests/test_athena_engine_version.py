import os
import sys
import unittest
from unittest.mock import MagicMock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from services.athena.drivers.AthenaWorkgroup import AthenaWorkgroup


def driver(selected, effective):
    workgroup = {
        'Name': 'wg-test', 'State': 'ENABLED', '_name': 'wg-test', '_tags': [],
        '_region': 'eu-central-1',
        'Configuration': {'EngineVersion': {
            'SelectedEngineVersion': selected, 'EffectiveEngineVersion': effective}},
    }
    return AthenaWorkgroup(workgroup, MagicMock(), MagicMock())


class TestAthenaEngineVersionOutdated(unittest.TestCase):
    def status(self, selected, effective):
        d = driver(selected, effective)
        d._checkAthenaEngineVersionOutdated()
        return d.results['athenaEngineVersionOutdated'][0]

    def test_version_3_is_not_outdated(self):
        self.assertEqual(self.status('Athena engine version 3', 'Athena engine version 3'), 1)

    def test_future_numbered_engine_is_not_outdated(self):
        # Hypothetical label: no numbered engine above 3 exists yet. The check
        # parses the trailing number, so a future "version N" must still pass.
        self.assertEqual(self.status('Athena engine version 5', 'Athena engine version 5'), 1)

    def test_auto_reads_effective_version(self):
        self.assertEqual(self.status('AUTO', 'Athena engine version 3'), 1)


if __name__ == '__main__':
    unittest.main()
