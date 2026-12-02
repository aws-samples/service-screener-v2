import botocore

import json
import time

from utils.Config import Config
from utils.Tools import _pr
from utils.IamRoleLastUsedCache import IamRoleLastUsedCache
from services.Service import Service
from services.iam.drivers.IamRole import IamRole
from services.iam.drivers.IamGroup import IamGroup
from services.iam.drivers.IamUser import IamUser
from services.iam.drivers.IamAccount import IamAccount
from services.iam.drivers.IamOrgData import OrgData
from services.iam.drivers.IamTrust import buildTrustContext

from utils.Tools import _pi

class Iam(Service):
    def __init__(self, region):
        super().__init__(region)
        
        ssBoto = self.ssBoto
        self.iamClient = ssBoto.client('iam', config=self.bConfig)
        
        self.awsClients = {
            'iamClient': self.iamClient,
            'orgClient': ssBoto.client('organizations'),
            'accClient': ssBoto.client('account', config=self.bConfig),
            'sppClient': ssBoto.client('support', config=self.bConfig),
            # 'gdClient': ssBoto.client('guardduty', config=self.bConfig),
            'budgetClient': ssBoto.client('budgets', config=self.bConfig),
            'curClient': ssBoto.client('cur', config=self.bConfig),
            'ctClient': ssBoto.client('cloudtrail', config=self.bConfig),
            'backupClient': ssBoto.client('backup', config=self.bConfig)
        }
        
        # Bulk pre-fetched IAM data
        self._authDetails = None
        self._policyDocumentMap = None
        self._bedrockCredentialMap = None
        # get_credential_report() response read by getUsers(), reused by IamAccount
        self._credentialReport = None

    def _prefetchBedrockApiKeys(self):
        """List long-term Amazon Bedrock API keys (service-specific credentials) for all users in one call"""
        if self._bedrockCredentialMap is not None:
            return

        self._bedrockCredentialMap = {}
        try:
            marker = None
            while True:
                params = {'ServiceName': 'bedrock.amazonaws.com', 'AllUsers': True}
                if marker:
                    params['Marker'] = marker
                results = self.iamClient.list_service_specific_credentials(**params)
                for cred in results.get('ServiceSpecificCredentials', []):
                    self._bedrockCredentialMap.setdefault(cred['UserName'], []).append(cred)

                marker = results.get('Marker')
                if not results.get('IsTruncated') or not marker:
                    break
        except botocore.exceptions.ClientError as e:
            print('Unable to list Bedrock API keys: ', e.response['Error']['Code'])

    def _prefetchAll(self):
        """Bulk fetch all IAM data in one paginated API call"""
        if self._authDetails is not None:
            return
        
        self._authDetails = {'roles': [], 'users': [], 'groups': [], 'policies': []}
        paginator = self.iamClient.get_paginator('get_account_authorization_details')
        for page in paginator.paginate():
            self._authDetails['roles'].extend(page.get('RoleDetailList', []))
            self._authDetails['users'].extend(page.get('UserDetailList', []))
            self._authDetails['groups'].extend(page.get('GroupDetailList', []))
            self._authDetails['policies'].extend(page.get('Policies', []))
        
        # Build policy ARN -> default version document lookup
        self._policyDocumentMap = {}
        for policy in self._authDetails['policies']:
            arn = policy['Arn']
            for ver in policy.get('PolicyVersionList', []):
                if ver.get('IsDefaultVersion'):
                    # No Document (seen on the AWS Emulator): leave the ARN out.
                    # Drivers that look up an attached policy by ARN then call
                    # get_policy + get_policy_version; broadSecretReadAccess reads
                    # PolicyVersionList directly and finds no statements.
                    if 'Document' in ver:
                        self._policyDocumentMap[arn] = ver['Document']
                    break
    
    ## Groups has no TAG attribute
    ## Unable to implement "TAG" filter
    def getGroups(self):
        # Use prefetched data if available - carries AttachedManagedPolicies/
        # GroupPolicyList that a bare list_groups() call doesn't, so drivers
        # can use it directly instead of falling back to per-group API calls.
        if self._authDetails and self._authDetails.get('groups'):
            return self._authDetails['groups']

        # Fallback to API
        arr = []
        results = self.iamClient.list_groups()
        arr = results.get('Groups')

        while results.get('Marker') is not None:
            results = self.iamClient.list_groups(
                Marker = results.get('Marker')
            )
            arr = arr + results.get('Groups')

        return arr
    
    def getRoles(self):
        # Use prefetched data if available
        if self._authDetails and self._authDetails.get('roles'):
            arr = []
            for v in self._authDetails['roles']:
                if (v['Path'] != '/service-role/' and v['Path'][0:18] != '/aws-service-role/') and (self._roleFilterByName(v['RoleName'])):
                    arr.append(v)
            
            if not self.tags:
                return arr
            
            finalArr = []
            for i, detail in enumerate(arr):
                nTag = detail.get('Tags', [])
                if self.resourceHasTags(nTag):
                    finalArr.append(arr[i])
            return finalArr
        
        # Fallback to API
        arr = []
        results = self.iamClient.list_roles()
        for v in results.get('Roles'):
            if (v['Path'] != '/service-role/' and v['Path'][0:18] != '/aws-service-role/') and (self._roleFilterByName(v['RoleName'])):
                arr.append(v)
                
        while results.get('Marker') is not None:
            results = self.iamClient.list_roles(Marker=results.get('Marker'))
            for v in results.get('Roles'):
                if (v['Path'] != '/service-role/' and v['Path'][0:18] != '/aws-service-role/') and (self._roleFilterByName(v['RoleName'])):
                    arr.append(v)
        
        if not self.tags:
            return arr
            
        finalArr = []
        for i, detail in enumerate(arr):
            tag = self.iamClient.list_role_tags(RoleName=detail['RoleName'])
            nTag = tag.get('Tags')
            if self.resourceHasTags(nTag):
                finalArr.append(arr[i])
            
        return finalArr
        
    def getUsers(self):
        self.getUserFlag = True
        arr = []
        
        try: 
            results = self.iamClient.get_credential_report()
        except botocore.exceptions.ClientError as e:
            if e.response['Error']['Code'] == 'ReportNotPresent' or e.response['Error']['Code'] == 'ReportExpired':
                resp = self.iamClient.generate_credential_report()
                print('Generating IAM Credential Report...')
                time.sleep(5)
        
        currCount = 0
        MAX_LOOPS = 5
        while not 'results' in locals() and currCount < MAX_LOOPS: 
            try:
                results = self.iamClient.get_credential_report()
            except botocore.exceptions.ClientError as e:
                currCount = currCount + 1
                if e.response['Error']['Code'] == 'ReportInProgress':
                    print('IAM Credential is still genererating, current counter: ' + str(currCount))
                elif e.response['Error']['Code'] == 'ReportExpired':
                    resp = self.iamClient.generate_credential_report()
                    print('IAM Credential expired, regenerating... : ' + str(currCount))
                else:
                    print('Unexpected error: ', e.response['Error']['Code'])
                    currCount = 10 #skip the loop entirely
                time.sleep(5)
        
        if not 'results' in locals():
            print('IAM Users scan will be skip, unable to acquire IamCredentialReports')
            return []
        
        self._credentialReport = results
        rows = results.get('Content')
        rows = rows.decode('UTF-8')
        
        row = rows.split("\n")
        
        fields = row[0].split(',')
        del row[0]
        for temp in row:
            # Skip blank lines (the report may end with a newline); a blank
            # row would otherwise become a user record with no fields.
            if not temp.strip():
                continue
            arr.append(dict(zip(fields, temp.split(','))))
        
        if not self.tags:
            return arr
            
        finalArr = []
        for i, detail in enumerate(arr):
            if detail['user'] == '<root_account>':
                finalArr.append(arr[i])
                continue
            
            tag = self.iamClient.list_user_tags(UserName=detail['user'])
            nTag = tag.get('Tags')
            if self.resourceHasTags(nTag):
                finalArr.append(arr[i])
            
            
        return finalArr
        
    def _getBedrockKeyUsersMissingFromReport(self, users):
        """
        The credential report is regenerated at most every 4 hours, so recently created
        Bedrock API key users may be missing. Build placeholder rows for them so the
        Bedrock API key check still runs; other user checks skip 'no_information' values.
        """
        reported = set(u['user'] for u in users)
        candidates = set(self._bedrockCredentialMap.keys())
        for u in self._authDetails.get('users', []):
            if IamUser.BEDROCK_API_KEY_USER_PREFIX in u['UserName'].lower():
                candidates.add(u['UserName'])

        arr = []
        for name in sorted(candidates - reported):
            detail = next((u for u in self._authDetails.get('users', []) if u['UserName'] == name), {})
            if self.tags and not self.resourceHasTags(detail.get('Tags', [])):
                continue

            print('IAM User {} not yet in credential report, scanning Bedrock API key only'.format(name))
            arr.append({
                'user': name,
                'mfa_active': 'false',
                'password_enabled': 'false',
                'password_last_used': 'no_information',
                'password_last_changed': 'no_information',
                'access_key_1_active': 'false',
                'access_key_2_active': 'false'
            })
        return arr

    def advise(self):
        objs = {}
        users = {}
        roles = {}
        
        # Bulk fetch all IAM data upfront
        self._prefetchAll()
        self._prefetchBedrockApiKeys()

        users = self.getUsers()
        if self.getUserFlag == False:
            return objs
        
        for user in users + self._getBedrockKeyUsersMissingFromReport(users):
            _pi('IAM::User', user['user'])
            obj = IamUser(user, self.iamClient, self._authDetails, self._policyDocumentMap, self._bedrockCredentialMap)
            obj.run(self.__class__)
            
            identifier = "<b>root_id</b>" if user['user'] == "<root_account>" else user['user']
            objs['User::' + identifier] = obj.getInfo()
            del obj
        
        roles = self.getRoles()
        pendingRoleNames = {r['RoleName'] for r in self.registerItems(
            'IamRole', roles, idFn=lambda r: r['RoleName']
        )}

        ## Persistent, cross-run cache for RoleLastUsed (separate from the per-run
        ## checkpoint above) - RoleLastUsed doesn't change fast enough to need a
        ## fresh get_role() call on every scan of the same account.
        accountId = (Config.get('stsInfo', {}) or {}).get('Account', 'default')
        roleLastUsedCache = IamRoleLastUsedCache.load(accountId)
        cacheSizeBefore = len(roleLastUsedCache)

        ## Org membership for third-party trust classification (read-only,
        ## describe_organization + list_accounts, each called once).
        ## The same OrgData (cached) is handed to IamAccount, so these reads are
        ## not repeated there.
        orgData = OrgData(self.awsClients['orgClient'], accountId if accountId != 'default' else None)
        trustContext = buildTrustContext(orgData, accountId if accountId != 'default' else None)

        for role in roles:
            _pi('IAM::Role', role['RoleName'])

            if role['RoleName'] not in pendingRoleNames:
                ## Already checkpointed. IamRole.__init__ unconditionally calls get_role()
                ## via _enrichRoleDetail() whenever 'RoleLastUsed' isn't already present -
                ## and get_account_authorization_details never includes it. Seed a
                ## placeholder (on a copy, not the shared _authDetails entry) so that
                ## early-return check is satisfied and the per-role get_role() call -
                ## the exact call that crashed a 2,400-role account in the original bug
                ## report - is skipped for cached roles.
                role = dict(role)
                role['RoleLastUsed'] = {}

            obj = IamRole(role, self.iamClient, self._authDetails, self._policyDocumentMap, roleLastUsedCache, trustContext)
            obj.run(self.__class__)

            objs['Role::' + role['RoleName']] = obj.getInfo()
            del obj

        if len(roleLastUsedCache) != cacheSizeBefore:
            IamRoleLastUsedCache.save(accountId, roleLastUsedCache)

        groups = self.getGroups()
        for group in groups:
            _pi('IAM::Group', group['GroupName'])
            obj = IamGroup(group, self.iamClient, self._authDetails, self._policyDocumentMap)
            obj.run(self.__class__)
            
            objs['Group::' + group['GroupName']] = obj.getInfo()
            del obj
        
        _pi('IAM:Account')
        obj = IamAccount(None, self.awsClients, users, roles, self.ssBoto, self._authDetails, self._policyDocumentMap,
                         orgData=orgData, credentialReport=self._credentialReport)
        obj.run(self.__class__)
        objs['Account::Config'] = obj.getInfo()
        
        return objs
    
    def _roleFilterByName(self, rn):
        keywords = [
            'AmazonSSMRole',
            'DO-NOT-DELETE',
            'Isengard',
            'AwsSecurityNacundaAudit',
            'AwsSecurityAudit',
            'GatedGarden',
            'PVRE-SSMOnboarding',
            'PVRE-Maintenance',
            'InternalAuditInternal',
            'isengard-',
            'AWS-QuickSetup',
        ]
        
        for kw in keywords:
            if kw in rn:
                return False
        return True
        
if __name__ == "__main__":
    Config.init()
    o = Iam('us-east-1')
    out = o.advise()
    _pr(out)
    
