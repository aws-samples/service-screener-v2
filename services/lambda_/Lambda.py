import boto3
from botocore.exceptions import ClientError
# import os
# import importlib

from services.lambda_.drivers.LambdaCommon import LambdaCommon
from services.lambda_.drivers.LambdaCodeSigningConfig import LambdaCodeSigningConfig
from services.Service import Service
from utils.Config import Config

from utils.Tools import _pi

class Lambda(Service):
    def __init__(self, region):
        super().__init__(region)
        self.region = region
        
        ssBoto = self.ssBoto
        self.lambda_client = ssBoto.client("lambda", config=self.bConfig)
        self.iam_client = ssBoto.client("iam", config=self.bConfig)
        self.signer_client = ssBoto.client("signer", config=self.bConfig)
        # lambdaVpcSingleAz (ec2:DescribeSubnets) and
        # lambdaInvokeNotLoggedByCloudTrail (cloudtrail:DescribeTrails, GetEventSelectors)
        self.ec2_client = ssBoto.client("ec2", config=self.bConfig)
        self.cloudtrail_client = ssBoto.client("cloudtrail", config=self.bConfig)
        self.tags = []

    def get_resources(self):
        functions = []
        next_token = None

        while True:
            if next_token:
                response = self.lambda_client.list_functions(Marker=next_token)
            else:
                response = self.lambda_client.list_functions()

            functions.extend(response["Functions"])

            if "NextMarker" in response:
                next_token = response["NextMarker"]
            else:
                break

        if not self.tags:
            return functions

        filtered_functions = []

        for function in functions:
            response = self.lambda_client.list_tags(
                Resource=function["FunctionArn"]
            )
            tags = response.get("Tags")
            nTags = self.convertKeyPairTagToTagFormat(tags)
            if self.resourceHasTags(nTags):
                filtered_functions.append(function)

        return filtered_functions

    def advise(self):
        objs = {}
        func_role_map = {}
        role_count = {}

        lambdas = self.get_resources()

        for lambda_function in lambdas:
            role = lambda_function["Role"]
            if role not in role_count:
                role_count[role] = 0
            role_count[role] += 1
            func_role_map[lambda_function["FunctionArn"]] = role

        for lambda_function in lambdas:
            driver = "lambda_common"

            try:
                # module = importlib.import_module(f"drivers.{driver}")
                # cls = getattr(module, driver)
                _pi('Lambda', lambda_function['FunctionName'])
                # obj = cls(lambda_function, self.lambda_client, self.iam_client, role_count)
                obj = LambdaCommon(lambda_function, self.lambda_client, self.iam_client, role_count, self.bConfig,
                                   ec2_client=self.ec2_client, cloudtrail_client=self.cloudtrail_client)
                obj.run(self.__class__)
                objs[f"Lambda::{lambda_function['FunctionName']}"] = obj.getInfo()
            except (ImportError, AttributeError):
                print(f"Failed to load driver {driver}")

        for csc in self.get_code_signing_configs():
            cscId = csc.get('CodeSigningConfigId', csc.get('CodeSigningConfigArn'))
            _pi('Lambda::CodeSigningConfig', cscId)
            obj = LambdaCodeSigningConfig(csc, self.signer_client)
            obj.run(self.__class__)
            objs[f"Lambda::CodeSigningConfig::{cscId}"] = obj.getInfo()

        return objs

    def get_code_signing_configs(self):
        configs = []
        try:
            paginator = self.lambda_client.get_paginator('list_code_signing_configs')
            for page in paginator.paginate():
                configs.extend(page.get('CodeSigningConfigs', []))
        except ClientError as e:
            print(f"Unable to list Lambda code signing configs ({e.response['Error']['Code']})")
            return []

        if not self.tags:
            return configs

        filtered = []
        for csc in configs:
            try:
                tags = self.lambda_client.list_tags(Resource=csc['CodeSigningConfigArn']).get('Tags')
            except ClientError:
                continue
            if self.resourceHasTags(self.convertKeyPairTagToTagFormat(tags)):
                filtered.append(csc)
        return filtered
            
            
if __name__ == "__main__":
    Config.init()
    o = Lambda('ap-southeast-1')
    out = o.get_resources()
    print(out)
