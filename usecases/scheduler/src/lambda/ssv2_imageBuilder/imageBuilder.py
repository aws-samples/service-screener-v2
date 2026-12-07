"""Custom resource: build the scan image in CodeBuild during cdk deploy and wait for it.

on_event starts the build; is_complete polls it. The CDK Provider framework calls
is_complete until it returns True, so the stack (and the Batch job definition that
depends on this resource) only finishes once the image is in ECR. A failed build
fails the deploy, and CloudFormation rolls back to the previous image.
"""
import boto3

codebuild = boto3.client('codebuild')


def on_event(event, context):
    props = event['ResourceProperties']
    if event['RequestType'] == 'Delete':
        # Images stay in ECR; nothing to undo.
        return {'PhysicalResourceId': event['PhysicalResourceId']}
    build = codebuild.start_build(projectName=props['ProjectName'])['build']
    print('Started ' + build['id'] + ' for tag ' + props['ImageTag'])
    return {
        'PhysicalResourceId': props['ProjectName'] + ':' + props['ImageTag'],
        'Data': {'BuildId': build['id']},
    }


def is_complete(event, context):
    if event['RequestType'] == 'Delete':
        return {'IsComplete': True}
    build_id = event['Data']['BuildId']
    builds = codebuild.batch_get_builds(ids=[build_id])['builds']
    if not builds:
        raise RuntimeError('Build not found: ' + build_id)
    status = builds[0]['buildStatus']
    if status == 'IN_PROGRESS':
        return {'IsComplete': False}
    if status == 'SUCCEEDED':
        return {'IsComplete': True, 'Data': {'BuildId': build_id}}
    link = builds[0].get('logs', {}).get('deepLink', '')
    raise RuntimeError('Image build ' + build_id + ' ended ' + status + '. Logs: ' + link)
