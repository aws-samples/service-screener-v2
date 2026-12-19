import urllib.parse
from datetime import date

import boto3
import botocore

from utils.Config import Config
from utils.Policy import Policy
from services.Evaluator import Evaluator

class S3Control(Evaluator):
    def __init__(self, s3Control, mrapClient=None):
        super().__init__()
        self.s3Control = s3Control
        ## s3control client in us-west-2: the only Region that serves the
        ## Multi-Region Access Point control plane API.
        self.mrapClient = mrapClient

        self._resourceName = 'S3AccountLevel'
        
        self.init()
    
    def _checkAccountPublicAccessBlock(self):
        stsInfo = Config.get('stsInfo') or {}
        accountId = stsInfo.get('Account')
        if not accountId:
            self.results['S3AccountPublicAccessBlock'] = [0, 'Unable to evaluate (account id unavailable)']
            return

        try:
            resp = self.s3Control.get_public_access_block(
                AccountId = accountId
            )
        except botocore.exceptions.ClientError as e:
            code = e.response['Error']['Code']
            if code == 'NoSuchPublicAccessBlockConfiguration':
                self.results['S3AccountPublicAccessBlock'] = [-1, 'Off']
            else:
                # AccessDenied etc. is not evidence that BPA is off.
                self.results['S3AccountPublicAccessBlock'] = [0, f'Unable to evaluate ({code})']
            return
        except botocore.exceptions.BotoCoreError as e:
            self.results['S3AccountPublicAccessBlock'] = [0, f'Unable to evaluate ({type(e).__name__})']
            return
        
        for param, val in resp['PublicAccessBlockConfiguration'].items():
            if val == False:
                self.results['S3AccountPublicAccessBlock'] = [-1, 'Off']
                return
            
        self.results['S3AccountPublicAccessBlock'] = [1,'On'] 

    def _checkStorageLens(self):
        """
        Check if S3 Storage Lens is enabled for the account.
        Storage Lens provides organization-wide visibility into storage usage,
        cost optimization opportunities, and security posture.
        """
        self.results['StorageLens'] = [-1, 'Not enabled']
        
        try:
            stsInfo = Config.get('stsInfo')
            if not stsInfo:
                print("Unable to retrieve account information for Storage Lens check")
                self.results['StorageLens'] = [0, 'Unable to evaluate (account id unavailable)']
                return
        except Exception as e:
            print(f'Unable to get account info for Storage Lens: {e}')
            self.results['StorageLens'] = [0, 'Unable to evaluate (account id unavailable)']
            return
        
        try:
            # List all Storage Lens configurations for the account
            resp = self.s3Control.list_storage_lens_configurations(
                AccountId=stsInfo['Account']
            )
            
            configs = resp.get('StorageLensConfigurationList', [])
            
            # Check if any configuration is enabled
            enabled_configs = []
            for config in configs:
                config_id = config.get('Id', '')
                is_enabled = config.get('IsEnabled', False)
                
                if is_enabled:
                    enabled_configs.append(config_id)
            
            if enabled_configs:
                config_count = len(enabled_configs)
                self.results['StorageLens'] = [1, f'{config_count} configuration(s) enabled']
            # else: remains as 'Not enabled'
                
        except botocore.exceptions.ClientError as e:
            error_code = e.response['Error']['Code']
            if error_code == 'NoSuchConfiguration':
                # No configurations exist
                self.results['StorageLens'] = [-1, 'Not enabled']
            else:
                # An API error is not evidence that Storage Lens is disabled.
                print(f"Unable to check Storage Lens: {error_code}")
                self.results['StorageLens'] = [0, f'Unable to evaluate ({error_code})']
        except botocore.exceptions.BotoCoreError as e:
            self.results['StorageLens'] = [0, f'Unable to evaluate ({type(e).__name__})']

    MRAP_BPA_FIELDS = ('BlockPublicAcls', 'IgnorePublicAcls', 'BlockPublicPolicy', 'RestrictPublicBuckets')
    MRAP_MAX_LISTED = 10

    def _checkMultiRegionAccessPointBPA(self):
        """Prowler s3_multi_region_access_point_public_access_block: every
        Multi-Region Access Point has all four Block Public Access settings on.
        (The settings are fixed at creation and cannot be changed later.)"""
        key = 'S3MultiRegionAccessPointBPA'
        if self.mrapClient is None:
            return
        accountId = (Config.get('stsInfo') or {}).get('Account')
        if not accountId:
            self.results[key] = [0, 'Unable to evaluate (account id unavailable)']
            return
        points = []
        try:
            kwargs = {'AccountId': accountId}
            while True:
                resp = self.mrapClient.list_multi_region_access_points(**kwargs)
                points += resp.get('AccessPoints', []) or []
                if not resp.get('NextToken'):
                    break
                kwargs['NextToken'] = resp['NextToken']
        except botocore.exceptions.ClientError as e:
            self.results[key] = [0, f"Unable to evaluate ({e.response.get('Error', {}).get('Code', 'ClientError')})"]
            return
        except botocore.exceptions.BotoCoreError as e:
            self.results[key] = [0, f'Unable to evaluate ({type(e).__name__})']
            return
        if not points:
            return
        open_ = []
        for p in points:
            bpa = p.get('PublicAccessBlock') or {}
            off = [f for f in self.MRAP_BPA_FIELDS if bpa.get(f) is not True]
            if off:
                open_.append(f"{p.get('Name', '?')} ({', '.join(off)} off)")
        if open_:
            more = len(open_) - self.MRAP_MAX_LISTED
            self.results[key] = [-1, '; '.join(open_[:self.MRAP_MAX_LISTED]) + (f' and {more} more' if more > 0 else '')]
        else:
            self.results[key] = [1, f'All {len(points)} Multi-Region Access Point(s) block public access']
