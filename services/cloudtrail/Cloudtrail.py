import botocore

import json
import time

from utils.Config import Config
from botocore.config import Config as bConfig
from services.Service import Service
from services.cloudtrail.drivers.CloudtrailCommon import CloudtrailCommon
from services.cloudtrail.drivers.CloudtrailAccount import CloudtrailAccount
from services.cloudtrail.drivers import CloudtrailThreatHelper as threat

from utils.Tools import _pi

class Cloudtrail(Service):
    def __init__(self, region):
        super().__init__(region)
        
        ssBoto = self.ssBoto
        self.ctClient = ssBoto.client('cloudtrail', config=self.bConfig)
        self.snsClient = ssBoto.client('sns', config=self.bConfig)
        self.s3Client = ssBoto.client('s3')
        
    def getTrails(self):
        results = []
        ctClient = self.ctClient
        resp = ctClient.list_trails()
        results += resp.get('Trails')
        
        while True:
            if resp.get('NextToken') == None:
                break
            
            resp = ctClient.list_trails(NextToken = resp.get('NextToken'))
            results += resp.get('Trails')
        
        
        if not self.tags:
            return results    
        
        finalArr = []
        for i, detail in enumerate(results):
            ctInfo = detail['TrailARN'].split(':')
            
            ## despite cloudtrail seems like a "global api", for list_tags, need to call based on region tho.
            ## need to create separate boto instance for that region
            myTmpCtClient = self.ssBoto.client('cloudtrail', config=bConfig(region_name=ctInfo[3]))
            tags = myTmpCtClient.list_tags(ResourceIdList=[detail['TrailARN']])
            
            if self.resourceHasTags(tags.get('ResourceTagList')[0]['TagsList']):
                finalArr.append(results[i])
        
        return finalArr
        
    
    def _noRetryConfig(self):
        noRetry = bConfig(retries={'mode': 'standard', 'max_attempts': 1},
                          connect_timeout=threat.CONNECT_TIMEOUT_SECONDS,
                          read_timeout=threat.READ_TIMEOUT_SECONDS)
        return self.bConfig.merge(noRetry) if self.bConfig else noRetry

    def advise(self):
        ## Will loop through all trail, and set to True if any has MultiRegion
        ## Trails already evaluated in an earlier region are skipped below (CloudTrail_ranList),
        ## so keep the account-wide flags from earlier regions instead of resetting them.
        ## The flags live in the process-wide Config, so reset them whenever the scanned
        ## account changes (--sequential multi-account scans run in one process).
        accountId = (Config.get('stsInfo', {}) or {}).get('Account')
        resetAll = Config.get('CloudTrail_scanAccount', None) != accountId
        if resetAll:
            Config.set('CloudTrail_scanAccount', accountId)
            Config.set('CloudTrail_ranList', [])
        for k, v in [('CloudTrail_hasOneMultiRegion', False), ('CloudTrail_hasGlobalServEnabled', False),
                     ('CloudTrail_listGlobalServEnabled', []), ('CloudTrail_hasManagementEventsCaptured', False),
                     ('CloudTrail_hasDataEventsCaptured', False), ('CloudTrail_threatSpent', 0.0)]:
            if resetAll or Config.get(k, None) is None:
                Config.set(k, v)
        
        objs = {}
        trails = self.getTrails()
        
        ctRanList = Config.get('CloudTrail_ranList', [])
        
        for trail in trails:
            if trail['TrailARN'] in ctRanList:
                print('[Cloudtrail::SKIPPED] {} executed in other regions'.format(trail['Name']))
                continue
            
            _pi('Cloudtrail', trail['Name'])
            ctRanList.append(trail['TrailARN'])
            
            obj = CloudtrailCommon(trail, self.ctClient, self.snsClient, self.s3Client)
            obj.run(self.__class__)
            objs['Cloudtrail::' + trail['Name']] = obj.getInfo()
            del obj
        
        Config.set('CloudTrail_ranList', ctRanList)
        
        _pi('CloudTrail:Common')
        obj = CloudtrailAccount(self.ctClient, len(trails), s3Client=self.s3Client,
                                cfgClient=self.ssBoto.client('config', config=self.bConfig),
                                orgClient=self.ssBoto.client('organizations', config=self.bConfig),
                                ## no retries: a throttled LookupEvents ends the threat sample at once
                                lookupClient=self.ssBoto.client('cloudtrail', config=self._noRetryConfig()),
                                agentcoreClient=self.ssBoto.client('bedrock-agentcore-control', config=self.bConfig))
        obj.run(self.__class__)
        objs['Cloudtrail::General'] = obj.getInfo()
        del obj
        
        # print(objs)
        
        return objs