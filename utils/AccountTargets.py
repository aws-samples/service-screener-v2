"""Which accounts a run scans and the per-account setup main() does for each:
boto3 sessions, cross-account roles, the STS identity, the scan-role check,
the account dropdown list and the CloudFormation audit marker."""
import json
import sys

import boto3
import botocore.exceptions as _botoErr

from utils.Config import Config
from utils.CrossAccountsValidator import CrossAccountsValidator
from utils.Tools import _info

_NO_CREDENTIAL_ERRORS = (
    _botoErr.NoCredentialsError,
    _botoErr.PartialCredentialsError,
    _botoErr.CredentialRetrievalError,
    _botoErr.SSOError,
    _botoErr.TokenRetrievalError,
    _botoErr.RefreshNonRecoverableWhenCredentialsExpiredError,
)


_REJECTED_CREDENTIAL_CODES = {
    'ExpiredToken', 'ExpiredTokenException', 'InvalidClientTokenId',
    'SignatureDoesNotMatch', 'UnrecognizedClientException', 'InvalidToken',
}


_CREDENTIAL_HINT = "Check them with 'aws sts get-caller-identity', or pass --profile <name>. Add --debug 1 for details."


def credentialErrorLine(e):
    """One line saying what is wrong with the AWS sign-in and how to fix it,
    or None when e is not a sign-in problem."""
    if isinstance(e, _botoErr.ProfileNotFound):
        return "Error: {}. List profiles with 'aws configure list-profiles', or drop --profile to use the default.".format(e)
    if isinstance(e, _NO_CREDENTIAL_ERRORS):
        return "Error: no usable AWS credentials ({}). {}".format(e, _CREDENTIAL_HINT)
    if isinstance(e, _botoErr.ClientError):
        code = e.response.get('Error', {}).get('Code')
        if code in _REJECTED_CREDENTIAL_CODES:
            return "Error: AWS rejected the credentials ({}). {}".format(code, _CREDENTIAL_HINT)
    return None


def exitOnCredentialError(e, debug):
    """Call from an except block: a sign-in problem prints one line and exits 1;
    anything else, or --debug, re-raises with its traceback."""
    line = credentialErrorLine(e)
    if line is None or debug:
        raise e
    print(line, file=sys.stderr)
    sys.exit(1)


DEFAULT_SESSION_REGION = 'us-east-1'


def defaultSession(cliOptions, debug):
    """The boto3 session for the current credentials (--profile if given).
    Returns (session, its kwargs); exits 1 on a sign-in problem."""
    boto3args = {'region_name': DEFAULT_SESSION_REGION}
    profile = cliOptions['profile']
    if not profile == False:
        boto3args['profile_name'] = profile

    try:
        defaultBoto3 = boto3.Session(**boto3args)
    except Exception as e:
        exitOnCredentialError(e, debug)
    return defaultBoto3, boto3args


def resolveAccounts(cliOptions, crossAccounts):
    """{accountId or 'default': boto3 kwargs} for each account to scan.
    Exits (status 0) when --crossAccounts validation fails."""
    rolesCred = {}
    if crossAccounts == True:
        _info('Cross Accounts requested, validating necessary configurations...')
        cav = CrossAccountsValidator()
        cav.checkIfNonDefaultRegionsInParams(cliOptions['regions'])
        cav.setIamGlobalEndpointTokenVersion()
        cav.runValidation()
        cav.resetIamGlobalEndpointTokenVersion()
        if cav.isValidated() == False:
            print('CrossAccountsFlag=True but failed to validate, exit...')
            exit()

        if cav.checkIfIncludeThisAccount() == True:
            rolesCred['default'] = {}

        tmp = cav.getCred()
        rolesCred.update(tmp)
    else:
        rolesCred = {'default': {}}
    return rolesCred


def useAccountSession(acctId, cred, defaultBoto3, boto3args):
    """Point Config's ssBoto / ssBotoKwargs at this account's session."""
    if acctId != 'default':
        tcred = cred.copy()
        tcred['region_name'] = DEFAULT_SESSION_REGION
        newSess = boto3.session.Session(**tcred)
        Config.set('ssBoto', newSess)
        Config.set('ssBotoKwargs', tcred)
    else:
        Config.set('ssBoto', defaultBoto3)
        Config.set('ssBotoKwargs', boto3args)


def loadAccountInfo(awsOptions, regions, debug):
    """STS identity of the current session into Config; prints the account
    banner. Exits 1 on a sign-in problem."""
    tempConfig = awsOptions.copy()
    tempConfig['region'] = regions[0]

    try:
        Config.setAccountInfo(tempConfig)
    except Exception as e:
        exitOnCredentialError(e, debug)
    acctInfo = Config.get('stsInfo')
    print("")
    print("=================================================")
    print("Processing the following account id: " + acctInfo['Account'])
    print("=================================================")
    print("")
    return acctInfo


def runScanRoleCheck(acctInfo, skip_role_check):
    """Warn when the scanning identity is over-permissive or may miss reads.
    Per account (cross-account: the assumed role there). Never blocks the scan;
    IamAccount reports it as scannerRoleOverPermissive / scannerRoleMissingPermissions."""
    Config.set('scanRoleCheck', None)
    if not skip_role_check:
        try:
            from utils.ScanRoleCheck import runCheck
            Config.set('scanRoleCheck', runCheck(Config.get('ssBoto'), acctInfo))
        except Exception as _e:
            print("[info] Scan role check skipped ({})".format(type(_e).__name__))
        print("")


def setAccountList(acctId, acctInfo, rolesCred):
    """First account only: the account dropdown list."""
    listOfAccts = []
    if acctId == 'default':
        listOfAccts.append(acctInfo['Account'])

    for tacctId, tcred in rolesCred.items():
        if tacctId != 'default':
            listOfAccts.append(tacctId)

    Config.set('ListOfAccounts', listOfAccts)


def readMpeId(cliOptions):
    """--others '{"mpe": {"id": ...}}' -> the id, or None. Exits (status 0)
    on invalid JSON."""
    mpeid = None
    otherParams = cliOptions.get('others', None)
    if otherParams is not None:
        try:
            oparams = json.loads(otherParams)
            mpeInfo = oparams.get('mpe', None)
            if mpeInfo is not None:
                mpeid = mpeInfo.get('id', None)
        except json.JSONDecodeError as e:
            print("Unable to read --others parameters, invalid JSON format provided")
            print(f"Error decoding JSON: {e}")
            exit()
    return mpeid


def createAuditMarker(cfnTrailObj, mpeid):
    """The empty CloudFormation stack that marks a scan in this account."""
    cfnAdditionalStr = None
    if mpeid is not None:
        cfnAdditionalStr = " --mpeid:{}".format(mpeid)
    cfnTrailObj.boto3init(cfnAdditionalStr)
    cfnTrailObj.createStack()
