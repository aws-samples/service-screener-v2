"""_prefetchAll must not crash when a default policy version has no Document.

Seen on the AWS Emulator after the full e2e seed: GetAccountAuthorizationDetails
returned a default version without 'Document', and the whole scan died with
KeyError. Such ARNs are left out of the map so callers use get_policy_version.
"""
from services.iam.Iam import Iam


class _Paginator:
    def __init__(self, page):
        self._page = page

    def paginate(self):
        return [self._page]


class _Client:
    def __init__(self, page):
        self._page = page

    def get_paginator(self, name):
        assert name == 'get_account_authorization_details'
        return _Paginator(self._page)


def test_default_version_without_document_is_skipped():
    doc = {'Version': '2012-10-17', 'Statement': []}
    page = {'Policies': [
        {'Arn': 'arn:aws:iam::aws:policy/NoDoc',
         'PolicyVersionList': [{'VersionId': 'v1', 'IsDefaultVersion': True}]},
        {'Arn': 'arn:aws:iam::000000000000:policy/WithDoc',
         'PolicyVersionList': [{'VersionId': 'v1', 'IsDefaultVersion': False, 'Document': {}},
                               {'VersionId': 'v2', 'IsDefaultVersion': True, 'Document': doc}]},
    ]}
    iam = object.__new__(Iam)
    iam._authDetails = None
    iam.iamClient = _Client(page)

    iam._prefetchAll()

    assert iam._policyDocumentMap == {'arn:aws:iam::000000000000:policy/WithDoc': doc}


def _account(policyDocumentMap, roles, fetched):
    from services.iam.drivers.IamAccount import IamAccount
    acct = object.__new__(IamAccount)
    acct.results = {}
    acct.roles = roles
    # One bounded user keeps the user loop on prefetched data (no list_users).
    acct._authDetails = {'users': [{'UserName': 'u', 'PermissionsBoundary': {'PermissionsBoundaryArn': 'b'}}], 'roles': roles}
    acct._policyDocumentMap = dict(policyDocumentMap)
    acct._policyDocumentsCache = dict(policyDocumentMap)

    def get_policy(arn):
        fetched.append(('get_policy', arn))
        return {'Policy': {'DefaultVersionId': 'v1'}}

    def get_policy_version(arn, ver):
        fetched.append(('get_policy_version', arn, ver))
        return {'PolicyVersion': {'Document': {'Statement': [
            {'Effect': 'Allow', 'Action': 'iam:CreateRole', 'Resource': '*'}]}}}

    acct._iamPolicy = get_policy
    acct._iamPolicyVersion = get_policy_version
    return acct


_ARN = 'arn:aws:iam::000000000000:policy/MakeRoles'
_ROLE = {'RoleName': 'app', 'Path': '/', 'RolePolicyList': [],
         'AttachedManagedPolicies': [{'PolicyName': 'MakeRoles', 'PolicyArn': _ARN}]}


def test_boundary_check_fetches_attached_policy_missing_from_map():
    fetched = []
    acct = _account({}, [_ROLE], fetched)

    acct._checkMissingPermissionsBoundaries()

    assert ('get_policy_version', _ARN, 'v1') in fetched
    assert acct.results['missingPermissionsBoundaries'] == [1, 'Role: app']


def test_boundary_check_uses_map_without_api_calls():
    fetched = []
    doc = {'Statement': [{'Effect': 'Allow', 'Action': 'iam:CreateRole', 'Resource': '*'}]}
    acct = _account({_ARN: doc}, [_ROLE], fetched)

    acct._checkMissingPermissionsBoundaries()

    assert fetched == []
    assert acct.results['missingPermissionsBoundaries'] == [1, 'Role: app']


def _common(versions):
    """IamCommon whose get_policy_version answers from `versions` {arn: PolicyVersion}."""
    from services.iam.drivers.IamCommon import IamCommon
    from utils.Config import Config
    c = object.__new__(IamCommon)
    c.results = {}
    c._iamPolicy = lambda arn: {'Policy': {'DefaultVersionId': 'v1'}}
    c._iamPolicyVersion = lambda arn, ver: {'PolicyVersion': versions[arn]}
    for arn in versions:
        Config.set('iam::mpolicy::' + arn, None)
    return c


def test_evaluate_manage_policy_skips_aws_managed_policy_without_document():
    """get_policy_version for an AWS managed policy came back with no
    Document (AWS Emulator): evaluateManagePolicy used to raise KeyError and
    lose the check. It now skips that policy, does not cache it, and still
    evaluates the others."""
    from utils.Config import Config
    noDoc = 'arn:aws:iam::aws:policy/ReadOnlyAccess'
    star = 'arn:aws:iam::000000000000:policy/S3All'
    c = _common({noDoc: {'VersionId': 'v1', 'IsDefaultVersion': True},
                 star: {'VersionId': 'v1', 'IsDefaultVersion': True, 'Document': {
                     'Version': '2012-10-17',
                     'Statement': [{'Effect': 'Allow', 'Action': 's3:*', 'Resource': '*'}]}}})

    c.evaluateManagePolicy([{'PolicyName': 'ReadOnlyAccess', 'PolicyArn': noDoc},
                            {'PolicyName': 'S3All', 'PolicyArn': star}])

    assert c.results['ManagedPolicyFullAccessOneServ'] == [-1, 'S3All']
    assert Config.get('iam::mpolicy::' + noDoc, None) is None
    assert Config.get('iam::mpolicy::' + star, None) is not None
    Config.set('iam::mpolicy::' + star, None)


def test_evaluate_manage_policy_handles_missing_policy_version():
    c = _common({'arn:aws:iam::aws:policy/Gone': None})
    c.evaluateManagePolicy([{'PolicyName': 'Gone', 'PolicyArn': 'arn:aws:iam::aws:policy/Gone'}])
    assert c.results == {}
