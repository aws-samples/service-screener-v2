"""FSx rules ported from Prowler (lane L5)."""
import os
import sys
from unittest.mock import MagicMock

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.Config import Config  # noqa: E402
from services.fsx.drivers.FsxFileSystem import FsxFileSystem  # noqa: E402


@pytest.fixture(autouse=True)
def _config():
    Config.init()
    Config.set('stsInfo', {'Account': '123456789012'})
    yield
    Config.init()


def _fsx(fsType, cfg, **kw):
    fs = {'FileSystemId': 'fs-1', 'FileSystemType': fsType, FsxFileSystem.TYPE_CONFIG_KEY[fsType]: cfg}
    fs.update(kw)
    return FsxFileSystem(fs, MagicMock())


@pytest.mark.parametrize('fsType, cfg, want', [
    ('WINDOWS', {'CopyTagsToBackups': False}, -1),
    ('WINDOWS', {'CopyTagsToBackups': True}, 1),
    ('LUSTRE', {'DeploymentType': 'PERSISTENT_2'}, -1),
    ('LUSTRE', {'DeploymentType': 'PERSISTENT_2', 'CopyTagsToBackups': True}, 1),
    ('LUSTRE', {'DeploymentType': 'SCRATCH_2', 'CopyTagsToBackups': False}, None),  # no backups
    ('OPENZFS', {'CopyTagsToBackups': False}, -1),
    ('ONTAP', {}, None),                                                             # no setting
])
def test_fsx_copy_tags_to_backups(fsType, cfg, want):
    d = _fsx(fsType, cfg)
    d._checkFsxCopyTagsToBackupsDisabled()
    got = d.results.get('fsxCopyTagsToBackupsDisabled')
    assert (got[0] if got else None) == want


@pytest.mark.parametrize('fsType, cfg, want', [
    ('OPENZFS', {'CopyTagsToVolumes': False}, -1),
    ('OPENZFS', {'CopyTagsToVolumes': True}, 1),
    ('WINDOWS', {}, None),
])
def test_fsx_copy_tags_to_volumes(fsType, cfg, want):
    d = _fsx(fsType, cfg)
    d._checkFsxCopyTagsToVolumesDisabled()
    got = d.results.get('fsxCopyTagsToVolumesDisabled')
    assert (got[0] if got else None) == want


@pytest.mark.parametrize('fsType, subnets, deployment, want', [
    ('WINDOWS', ['subnet-a'], 'SINGLE_AZ_2', -1),
    ('WINDOWS', ['subnet-a', 'subnet-b'], 'MULTI_AZ_1', 1),
    ('LUSTRE', ['subnet-a'], 'PERSISTENT_2', None),
])
def test_fsx_windows_multi_az(fsType, subnets, deployment, want):
    d = _fsx(fsType, {'DeploymentType': deployment}, SubnetIds=subnets)
    d._checkFsxWindowsSingleAz()
    got = d.results.get('fsxWindowsSingleAz')
    assert (got[0] if got else None) == want
