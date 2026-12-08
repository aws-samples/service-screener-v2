import os
import json
import boto3
import time
import botocore
from botocore.config import Config as bConfig

from utils.Config import Config
from utils.Tools import _warn, _info
import constants as _C

class CrossAccountsValidator():
    # Used when crossAccounts.json sets no RoleName; the default name in
    # usecases/crossAccounts/crossAccountRoleCF.yml
    DEFAULT_ROLENAME = 'ServiceScreenerAssumeRole'
    DEFAULT_ROLESESSIONNAME = 'ServiceScreenerCrossAcct'    #For CloudTrail tracking purpose, does not impact any logic
    DEFAULT_DURATIONSECONDS = 3600
    ROLEARN_PREFIX = 'arn:aws:iam::{accountId}:role/{roleName}'

    DEFAULT_REGIONS = [
        'us-east-1',
        'us-east-2',
        'us-west-1',
        'us-west-2',
        'ap-south-1',
        'ap-northeast-3',
        'ap-northeast-2',
        'ap-southeast-1',
        'ap-southeast-2',
        'ap-northeast-1',
        'ca-central-1',
        'eu-central-1',
        'eu-west-1',
        'eu-west-2',
        'eu-west-3',
        'eu-north-1',
        'sa-east-1'
    ]

    
    ## Remove sample in future
    CONFIGJSON = _C.ROOT_DIR + '/crossAccounts.json'
    ROLEINFO = {}
    
    VALIDATED = False
    REQUIRES_V2TOKEN = False
    IncludeThisAccount = True
    MAXTOKENCHECKRETRY = 5
    WAIT_TOKENCHECKRETRY = 3
    
    def __init__(self):
        iam = boto3.client('iam', region_name = 'us-east-1')
        self.iamClient = iam

    def checkIfNonDefaultRegionsInParams(self, regions):
        if not regions or not isinstance(regions, str):
            raise ValueError("Regions parameter must be a non-empty string")

        _regions = regions.strip().upper()
        
        if _regions == 'ALL':
            self.REQUIRES_V2TOKEN = True
            return
        
        try:
            region_list = [r.strip() for r in regions.split(',') if r.strip()]
            if not region_list:
                raise ValueError("No valid regions provided after splitting")
                
            self.REQUIRES_V2TOKEN = any(
                region not in self.DEFAULT_REGIONS 
                for region in region_list
            )
        except Exception as e:
            raise ValueError(f"Invalid regions format: {str(e)}")

    def setIamGlobalEndpointTokenVersion(self):
        if self.REQUIRES_V2TOKEN == False:
            print('Default region(s) detected, no need to change IAM:GlobalEndpointToken')
            return

        resp = self.iamClient.get_account_summary()
        SummaryMap = resp.get('SummaryMap')
        token = 1
        if 'GlobalEndpointTokenVersion' in SummaryMap:
            token = SummaryMap['GlobalEndpointTokenVersion']
        
        self.GlobalEndpointTokenVersion = token
        if self.GlobalEndpointTokenVersion == 1:
            print('Detected GlobalEndpointTokenVersion=1, changing to 2...')
            self.iamClient.set_security_token_service_preferences(
                GlobalEndpointTokenVersion='v2Token'
            )
            time.sleep(5)
            
    def runValidation(self):
        fileValidation = self.readConfig()
        
        if fileValidation == True:
            roleValidation = self.validateRoles()
            
        if fileValidation == True and roleValidation == True:
            self.VALIDATED = True
        else:
            print('Cross Account Roles failed')
            
    def isValidated(self):
        return self.VALIDATED
        
    def getCred(self):
        return self.ROLEINFO
        
    def resetIamGlobalEndpointTokenVersion(self):
        if self.REQUIRES_V2TOKEN == False:
            return

        if self.GlobalEndpointTokenVersion == 1:
            print('Cross Accounts Validation completed. Resetting GlobalEndpointTokenVersion=1')
            self.iamClient.set_security_token_service_preferences(
                GlobalEndpointTokenVersion='v1Token'    
            )

    def validateRoles(self):
        canProceedFlag = True
        generalDicts = self.crossAccountsDict['general']

        for acct, cfg in self.crossAccountsDict['accountLists'].items():
            params = {**generalDicts, **cfg}
            res = {k: v for k, v in params.items() if v}
        
            res['RoleSessionName'] = self.DEFAULT_ROLESESSIONNAME    
            res['RoleArn'] = self.getRoleArn(acct, res.pop('RoleName', None))
            res['DurationSeconds'] = self.DEFAULT_DURATIONSECONDS
        
            sts = boto3.client('sts')
        
            try:
                if self.REQUIRES_V2TOKEN:
                    # Only check token length if V2 token is required
                    tokenCheckPass = False
                    tokenCheckCounter = 1
                    while(tokenCheckPass == False and tokenCheckCounter <= self.MAXTOKENCHECKRETRY):
                        resp = sts.assume_role(**res)
                        cred = resp.get('Credentials')
                        if not cred:
                            raise ValueError("No credentials returned from assume_role")
                        
                        if len(cred['SessionToken']) < 700:
                            print('Attempt #{}, Waiting IAM GlobalEndpointTokenVersion to reflect V2 token, retry in {} seconds'
                                .format(tokenCheckCounter, self.WAIT_TOKENCHECKRETRY))
                            tokenCheckCounter = tokenCheckCounter + 1
                            time.sleep(self.WAIT_TOKENCHECKRETRY)
                        else:
                            tokenCheckPass = True
                
                    if tokenCheckPass == False:
                        print('... unable to acquired V2 token ...')
                        canProceedFlag = False
                        break
                else:
                    # For default regions, just assume the role once
                    resp = sts.assume_role(**res)
                    cred = resp.get('Credentials')
                    if not cred:
                        raise ValueError("No credentials returned from assume_role")
            
                # Verify all required credential components are present
                required_keys = ['AccessKeyId', 'SecretAccessKey', 'SessionToken']
                if not all(key in cred for key in required_keys):
                    missing_keys = [key for key in required_keys if key not in cred]
                    raise ValueError(f"Missing required credentials: {missing_keys}")
                
                print('[✔] {}, assume_role passed'.format(acct))
                
                self.ROLEINFO[acct] = {
                    'aws_access_key_id': cred['AccessKeyId'],
                    'aws_secret_access_key': cred['SecretAccessKey'],
                    'aws_session_token': cred['SessionToken']
                }
                
            except (botocore.exceptions.ClientError, ValueError) as err:
                canProceedFlag = False
                _warn("Unable to assume role, read more below")
                print('AcctId: {}'.format(acct), str(err))
                print(res)
                break
    
        return canProceedFlag
 
    def getRoleArn(self, acctId, roleName):
        if roleName == None:
            roleName = self.DEFAULT_ROLENAME
        
        return self.ROLEARN_PREFIX.format(accountId=acctId, roleName=roleName)
        
    def checkIfIncludeThisAccount(self):
        return self.IncludeThisAccount
    
    def readConfig(self):
        if os.path.exists(self.CONFIGJSON) == False:
            _warn('{} is not found, multiple accounts scan halted'.format(self.CONFIGJSON))
            return False
        
        generalErrMsg = "Unable to process {}, encounters error: {}"
        try:
            f = open(self.CONFIGJSON)
            data = json.load(f)
            f.close()
            
            self.IncludeThisAccount = True
            if 'general' in data and 'IncludeThisAccount' in data['general']:
                self.IncludeThisAccount = data['general']['IncludeThisAccount']
                del data['general']['IncludeThisAccount']
            
            self.crossAccountsDict = data
            if 'general' not in self.crossAccountsDict:
                _warn( generalErrMsg.format(self.CONFIGJSON, 'Missing <general> key') )
                return False
            if 'accountLists' not in self.crossAccountsDict:
                _warn( generalErrMsg.format(self.CONFIGJSON, 'Missing <accountLists> key') )
                return False
            
            return True
        except json.decoder.JSONDecodeError as err:
            _warn( generalErrMsg.format(self.CONFIGJSON, str(err)) )
            return False
        except Exception as err:
            _warn( generalErrMsg.format(self.CONFIGJSON, str(err)) )
            return False
