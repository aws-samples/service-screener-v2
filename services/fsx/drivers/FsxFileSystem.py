from services.Evaluator import Evaluator


class FsxFileSystem(Evaluator):
    """Checks for a single Amazon FSx file system (data comes from describe_file_systems)."""

    TYPE_CONFIG_KEY = {
        'WINDOWS': 'WindowsConfiguration',
        'LUSTRE': 'LustreConfiguration',
        'ONTAP': 'OntapConfiguration',
        'OPENZFS': 'OpenZFSConfiguration',
    }

    ## Lustre scratch file systems do not support backups at all
    LUSTRE_NO_BACKUP_DEPLOYMENTS = ('SCRATCH_1', 'SCRATCH_2')

    def __init__(self, fs, fsxClient):
        super().__init__()
        self.fs = fs
        self.fsxClient = fsxClient
        self._resourceName = fs.get('FileSystemId', 'unknown')
        self.init()

    def _checkFsxAutomaticBackupDisabled(self):
        key = 'fsxAutomaticBackupDisabled'
        fsType = self.fs.get('FileSystemType')
        lifecycle = self.fs.get('Lifecycle')
        cfgKey = self.TYPE_CONFIG_KEY.get(fsType)

        if lifecycle in ('DELETING', 'FAILED'):
            self.results[key] = [0, f'Unable to evaluate (file system is {lifecycle})']
            return
        if cfgKey is None:
            self.results[key] = [0, f'Unable to evaluate (unknown file system type {fsType})']
            return

        cfg = self.fs.get(cfgKey) or {}

        if fsType == 'LUSTRE':
            deployment = cfg.get('DeploymentType')
            if deployment in self.LUSTRE_NO_BACKUP_DEPLOYMENTS:
                self.results[key] = [0, f'Automatic backups not supported on Lustre {deployment} file systems']
                return
            ## Legacy S3 linking (ImportPath) on persistent file systems does not support backups
            if (cfg.get('DataRepositoryConfiguration') or {}).get('ImportPath'):
                self.results[key] = [0, 'Automatic backups not supported on Lustre file systems linked to S3 via ImportPath']
                return

        days = cfg.get('AutomaticBackupRetentionDays')
        if days is None:
            self.results[key] = [0, 'Unable to evaluate (AutomaticBackupRetentionDays not returned)']
            return

        if days == 0:
            self.results[key] = [-1, f'{fsType}: AutomaticBackupRetentionDays is 0']
        else:
            self.results[key] = [1, f'{fsType}: automatic backups retained {days} day(s)']

    def _checkFsxCopyTagsToBackupsDisabled(self):
        # Prowler fsx_file_system_copy_tags_to_backups_enabled (Lustre, Windows,
        # OpenZFS; ONTAP has no file-system-level setting). Lustre scratch file
        # systems have no backups, so they are skipped.
        key = 'fsxCopyTagsToBackupsDisabled'
        fsType = self.fs.get('FileSystemType')
        if fsType not in ('LUSTRE', 'WINDOWS', 'OPENZFS'):
            return
        cfg = self.fs.get(self.TYPE_CONFIG_KEY[fsType]) or {}
        if fsType == 'LUSTRE' and cfg.get('DeploymentType') in self.LUSTRE_NO_BACKUP_DEPLOYMENTS:
            return
        if cfg.get('CopyTagsToBackups') is True:
            self.results[key] = [1, f'{fsType}: CopyTagsToBackups on']
        else:
            self.results[key] = [-1, f'{fsType}: CopyTagsToBackups off']

    def _checkFsxCopyTagsToVolumesDisabled(self):
        # Prowler fsx_file_system_copy_tags_to_volumes_enabled (OpenZFS only)
        if self.fs.get('FileSystemType') != 'OPENZFS':
            return
        cfg = self.fs.get('OpenZFSConfiguration') or {}
        key = 'fsxCopyTagsToVolumesDisabled'
        self.results[key] = [1, 'CopyTagsToVolumes on'] if cfg.get('CopyTagsToVolumes') is True else [-1, 'CopyTagsToVolumes off']

    def _checkFsxWindowsSingleAz(self):
        # Prowler fsx_windows_file_system_multi_az_enabled (Multi-AZ = more than one subnet)
        if self.fs.get('FileSystemType') != 'WINDOWS':
            return
        deployment = (self.fs.get('WindowsConfiguration') or {}).get('DeploymentType', 'unknown')
        if len(self.fs.get('SubnetIds') or []) > 1:
            self.results['fsxWindowsSingleAz'] = [1, deployment]
        else:
            self.results['fsxWindowsSingleAz'] = [-1, deployment]
