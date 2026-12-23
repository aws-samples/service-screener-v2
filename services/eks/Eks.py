## https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/eks.html

import boto3
import botocore

from botocore.config import Config as AWSConfig
from utils.Config import Config
from services.Service import Service
from services.eks.drivers.EksCommon import EksCommon

from utils.Tools import _pi, _info

class Eks(Service):
    NOT_FOUND_CODES = ('ResourceNotFoundException', 'NotFoundException')

    def __init__(self, region):
        super().__init__(region)
        
        ssBoto = self.ssBoto
        self.eksClient = ssBoto.client('eks', config=self.bConfig)
        self.ec2Client = ssBoto.client('ec2', config=self.bConfig)
        self.iamClient = ssBoto.client('iam')
        self.ssmClient = ssBoto.client('ssm', config=self.bConfig)
        
    def getClusters(self):
        arr = []
        results = self.eksClient.list_clusters()
        arr = results.get('clusters')
        
        while results.get('nextToken') is not None:
            results = self.eksClient.list_clusters(
                nextToken = results.get('nextToken')
            )
            arr = arr + results.get('clusters')
        
        return arr
        
    def describeCluster(self, clusterName):
        response = self.eksClient.describe_cluster(
            name = clusterName
        )
        
        return response.get('cluster')
        
    def advise(self):
        objs = {}
        clusters = self.getClusters()
        pendingClusters = set(self.registerItems('EksCommon', clusters))

        for cluster in clusters:
            _pi('EKS:Cluster', cluster)

            if cluster not in pendingClusters:
                ## Already checkpointed - skip describe_cluster, Evaluator.run() serves the cached result.
                obj = EksCommon(cluster, None, self.eksClient, self.ec2Client, self.iamClient, self.ssmClient)
                obj.run(self.__class__)
                objs['Cluster::' + cluster] = obj.getInfo()
                continue

            ## A cluster deleted between list_clusters and here is skipped, not fatal.
            try:
                clusterInfo = self.describeCluster(cluster)
                if self.tags:
                    resp = self.eksClient.list_tags_for_resource(resourceArn=clusterInfo['arn'])
            except botocore.exceptions.ClientError as e:
                if e.response.get('Error', {}).get('Code') not in self.NOT_FOUND_CODES:
                    raise
                _info('EKS cluster ' + cluster + ' was not found (deleted during the scan?). Skipped')
                continue

            #if clusterInfo.get('status') == 'CREATING':
            #    print(cluster + " cluster is creating. Skipped")
            #    continue

            if self.tags:
                nTags = self.convertKeyPairTagToTagFormat(resp.get('tags'))
                if self.resourceHasTags(nTags) == False:
                    continue

            obj = EksCommon(cluster, clusterInfo, self.eksClient, self.ec2Client, self.iamClient, self.ssmClient)
            obj.run(self.__class__)
            objs['Cluster::' + cluster] = obj.getInfo()

        return objs
        