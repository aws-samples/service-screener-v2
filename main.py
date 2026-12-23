import time
import os
import shutil
import json
import locale
import logging
import sys
import csv
from datetime import datetime
from sys import platform

if platform == 'darwin':
    from multiprocess import Pool
else:
    import multiprocessing
    # Workers read state the parent put in Config (sessions, CLI params, paths);
    # only fork copies it. Python 3.14 made forkserver the Linux default.
    if 'fork' in multiprocessing.get_all_start_methods():
        Pool = multiprocessing.get_context('fork').Pool
    else:
        from multiprocessing import Pool

import boto3

from utils.Config import Config
from utils.Checkpoint import Checkpoint
from utils.ArguParser import ArguParser
from utils.RunOptions import isTrue
from utils.CfnTrail import CfnTrail
from utils import ForkResults
from utils import CostExplorer
from utils.CrossAccountsValidator import CrossAccountsValidator
from utils.SuppressionsManager import SuppressionsManager
from utils.Tools import _info, _warn
import constants as _C
from utils.AwsRegionSelector import AwsRegionSelector
from Screener import Screener
from utils.CustomPage.CustomPage import CustomPage
import botocore.exceptions as _botoErr

# Sign-in problems: no, partial, expired or SSO credentials (old issue #119).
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

def setup_logging():
    """Setup logging to capture all output to a timestamped log file"""
    # Create timestamp for log filename
    timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
    log_filename = f"ssv2-{timestamp}.log"
    
    # Create logs directory if it doesn't exist
    os.makedirs('logs', exist_ok=True)
    log_filepath = os.path.join('logs', log_filename)
    
    # Create a custom logger that captures print statements without buffering
    class TeeOutput:
        def __init__(self, original_stdout, log_file_path):
            self.original_stdout = original_stdout
            self.log_file_path = log_file_path
            
        def write(self, message):
            # Write to original stdout immediately (console)
            self.original_stdout.write(message)
            self.original_stdout.flush()
            
            # Also write to log file immediately (no buffering)
            if message.strip():  # Only log non-empty messages
                try:
                    with open(self.log_file_path, 'a', encoding='utf-8') as log_file:
                        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                        log_file.write(f"{timestamp} - {message.strip()}\n")
                        log_file.flush()  # Force immediate write to disk
                except Exception as e:
                    # If logging fails, don't break the main process
                    pass
                
        def flush(self):
            self.original_stdout.flush()
    
    # Redirect stdout to capture print statements
    sys.stdout = TeeOutput(sys.stdout, log_filepath)
    
    # Write initial log entries
    print(f"=== Service Screener v2 - Scan Started ===")
    print(f"Log file: {log_filepath}")
    print(f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 50)
    
    return log_filepath

def number_format(num, places=2):
    return locale.format_string("%.*f", (places, num), True)

def collect_fork_results(contexts, serviceStat, scanned):
    """Collect scan results from __fork directory files into contexts and stats"""
    hasGlobal = False
    for service, data in ForkResults.read():
        for kind in ('results', 'charts'):
            if kind in data:
                contexts.setdefault(service, {})[kind] = data[kind]
        if 'stat' in data:
            stat = data['stat']
            serviceStat[service] = stat['resources']
            for key in ('resources', 'rules', 'exceptions', 'timespent'):
                scanned[key] += stat[key]
            if service in Config.GLOBAL_SERVICES:
                hasGlobal = True
    return hasGlobal

def process_custom_pages(customPage, services, disable_custom_pages):
    """Process CustomPage data collection (TA, COH) and store results in Config"""
    if disable_custom_pages:
        _info("CustomPage processing disabled via --disable-custom-pages flag")
        Config.set('custom_page_data', {})
        return
    
    _info("Processing CustomPage data collection...")
    try:
        _info("Building CustomPage data (TA, COH) - this happens after all service scans are complete")
        customPage.buildPage()
        _info("CustomPage processing completed successfully")
        
        customPageData = customPage.getCustomPageData()
        if customPageData:
            _info(f"CustomPage data available for: {list(customPageData.keys())}")
            Config.set('custom_page_data', customPageData)
    except Exception as e:
        _warn(f"CustomPage processing failed: {str(e)}")
        Config.set('custom_page_data', {})

def run_content_enrichment(enable_enrichment, enrichment_categories, enrichment_timeout, serviceStat, contexts):
    """Fetch and process AWS content enrichment data for the Cloudscape UI"""
    if not enable_enrichment:
        _info("Content enrichment skipped (Cloudscape UI not built, or --disable-content-enrichment 1)")
        Config.set('enriched_content_data', '{"contentData": {}, "metadata": {}, "userPreferences": {}}')
        Config.set('content_enrichment_enabled', False)
        return
    
    try:
        from utils.ContentEnrichment import ContentAggregator, ContentProcessor, RelevanceEngine
        from utils.ContentEnrichment.models import UserContext
        
        detected_services = list(serviceStat.keys()) if serviceStat else []
        
        scan_findings = []
        for service, data in contexts.items():
            if 'results' in data:
                for result in data['results']:
                    if isinstance(result, dict) and result.get('status') in ['FAIL', 'WARN']:
                        scan_findings.append({
                            'service': service,
                            'category': result.get('category', 'general'),
                            'severity': result.get('status', 'INFO')
                        })
        
        user_context = UserContext(
            detected_services=detected_services,
            scan_findings=scan_findings
        )
        
        _info(f"Fetching AWS best practices and security insights (this may take 10-15 seconds)...")
        _info(f"Content enrichment: Processing {len(detected_services)} detected services...")
        
        requested_categories = [cat.strip() for cat in enrichment_categories.split(',')]
        
        content_aggregator = ContentAggregator(timeout=int(enrichment_timeout), max_retries=2)
        content_processor = ContentProcessor()
        relevance_engine = RelevanceEngine()
        
        raw_content = content_aggregator.fetch_aws_content()
        
        processed_content = {}
        total_items = 0
        
        for category, items in raw_content.items():
            if category not in requested_categories:
                continue
            
            processed_items = []
            for item in items:
                processed_item = content_processor.process_single_item(item)
                if processed_item:
                    relevance_score = relevance_engine.calculate_relevance(processed_item, user_context)
                    processed_item.relevance_score = relevance_score
                    processed_items.append(processed_item)
            
            filtered_items = content_aggregator.filter_by_services(processed_items, detected_services)
            prioritized_items = relevance_engine.prioritize_content(filtered_items, user_context)
            
            processed_content[category] = prioritized_items[:10]
            total_items += len(processed_content[category])
        
        enriched_content_data = content_aggregator.serialize_for_html(processed_content, detected_services)
        
        _info(f"✓ Content enrichment complete: {total_items} relevant items found")
        Config.set('enriched_content_data', enriched_content_data)
        Config.set('content_enrichment_enabled', True)
        
    except Exception as e:
        _warn(f"Content enrichment failed: {str(e)}")
        try:
            from utils.ContentEnrichment.error_handler import ContentEnrichmentErrorHandler
            error_handler = ContentEnrichmentErrorHandler()
            enriched_content_data = error_handler.create_empty_enrichment_data(detected_services)
            Config.set('enriched_content_data', enriched_content_data)
            Config.set('content_enrichment_enabled', False)
        except Exception as fallback_error:
            _warn(f"Failed to create fallback enrichment data: {str(fallback_error)}")
            Config.set('enriched_content_data', '{"contentData": {}, "metadata": {}, "userPreferences": {}}')
            Config.set('content_enrichment_enabled', False)

DEFAULT_SESSION_REGION = 'us-east-1'
ENRICHMENT_CATEGORIES = "security-reliability,ai-ml-genai,best-practices"
ENRICHMENT_TIMEOUT = 30


def parseOptions(cliOptions):
    """The CLI flags main() acts on, normalised to booleans. Writes the
    normalised crossAccounts back into cliOptions, which becomes _SS_PARAMS."""
    resume = cliOptions['resume']
    ## Tri-state: None means --resume wasn't specified, so Checkpoint auto-detects and may prompt.
    if resume is not None:
        resume = isTrue(resume)
    opts = {
        'debug': isTrue(cliOptions['debug']),
        'testmode': isTrue(cliOptions['ztestmode']),
        'filters': cliOptions['tags'],
        'crossAccounts': isTrue(cliOptions['crossAccounts']),
        'workerCounts': cliOptions['workerCounts'],
        'suppress_file': cliOptions['suppress_file'],
        'sequential': cliOptions['sequential'],
        'disable_custom_pages': isTrue(cliOptions['disable_custom_pages']),
        'disable_enrichment': isTrue(cliOptions['disable_content_enrichment']),
        'resume': resume,
        'skip_role_check': isTrue(cliOptions.get('skip_role_check')),
    }
    cliOptions['crossAccounts'] = opts['crossAccounts']
    return opts


def enrichmentEnabled(opts):
    """Content enrichment feeds the Cloudscape UI, so it runs when that UI is built."""
    from utils.OutputGenerator import OutputGenerator
    return OutputGenerator.hasCloudscapeBuild() and not opts['disable_enrichment']


def initConfig(opts, cliOptions):
    """Reset Config and store the run-wide keys. Returns the shared AWS options."""
    # <TODO> analyse the impact profile switching
    awsOptions = {
        'signature_version': Config.AWS_SDK['signature_version']
    }

    Config.init()
    Config.set('_AWS_OPTIONS', awsOptions)
    Config.set('DEBUG', opts['debug'])

    # Load suppressions if a file is provided (AFTER Config.init())
    if opts['suppress_file']:
        suppressions_manager = SuppressionsManager()
        if suppressions_manager.load_suppressions(opts['suppress_file']):
            Config.set('suppressions_manager', suppressions_manager)
    Config.set('disable_custom_pages', opts['disable_custom_pages'])
    Config.set("_SS_PARAMS", cliOptions)
    return awsOptions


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


def clearOldAccountFolders():
    """Cleanup existing static resources if any: adminlte/aws/<numeric>/."""
    for file in os.listdir(_C.ADMINLTE_DIR):
        if file.isnumeric() == True:
            shutil.rmtree(_C.ADMINLTE_DIR + '/' + file)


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


def resolveScope(cliOptions, skipRegionConfirm, debug):
    """(services, regions) to scan. Asks for regions when --regions is missing
    (saved back to cliOptions, so only the first account asks), expands
    --services ALL and --regions ALL."""
    if cliOptions['regions'] == None:
        print("--regions option is not present. Generating region list...")

        regions = AwsRegionSelector.prompt_for_region()
        if not regions or len(regions.split(',')) == 0:
            print("No valid region(s) selected. Exiting.")
            exit()

        # Set back to cli options
        cliOptions['regions'] = regions

    # Support --services ALL as a synonym for the full default services list
    # (mirrors the --regions ALL behavior below).
    if isinstance(cliOptions['services'], str) and cliOptions['services'].strip().upper() == 'ALL':
        cliOptions['services'] = ArguParser.CLI_ARGUMENT_RULES['services']['default']
        print("--services ALL detected. Using full default services list.")

    services = cliOptions['services'].split(',')
    regions = cliOptions['regions'].split(',')

    Config.set('PARAMS_REGION_ALL', False)
    if regions[0] == 'ALL':
        Config.set('PARAMS_REGION_ALL', True)
        ## Can pass in True for RegionSelector to skip prompt
        try:
            regions = AwsRegionSelector.get_all_enabled_regions(skipRegionConfirm)
        except Exception as e:
            exitOnCredentialError(e, debug)
    return services, regions


def startCheckpoint(services, regions, rolesCred, opts):
    """First account only: record the regions and set up --resume."""
    Config.set('REGIONS_SELECTED', regions)

    filters = opts['filters']
    manifestFilters = filters if isinstance(filters, list) else ([] if filters in (False, None) else [filters])
    manifest = Checkpoint.buildManifest(services, regions, manifestFilters, opts['crossAccounts'], list(rolesCred.keys()))
    Checkpoint.prepareForRun(opts['resume'], manifest)


def parseFrameworks(cliOptions):
    if len(cliOptions['frameworks']) > 0:
        return cliOptions['frameworks'].split(',')
    return []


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


def printCostExplorerLine(services, disable_custom_pages):
    ceLine = CostExplorer.startLine(services, not disable_custom_pages)
    if ceLine:
        _info(ceLine, alwaysPrint=True)
        print("")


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


def initSlowChecksLog():
    """Initialize per-run slow-checks log. Overwritten on each scan start;
    Evaluator.runSingleCheck / Evaluator.run() append rows when a check
    takes >= 3s. Path is stored in Config so drivers can find it."""
    try:
        slow_log_dir = Config.get('HTML_ACCOUNT_FOLDER_FULLPATH')
        if slow_log_dir:
            os.makedirs(slow_log_dir, exist_ok=True)
            slow_log_path = os.path.join(slow_log_dir, 'slow_checks.log')
            with open(slow_log_path, 'w', encoding='utf-8', newline='') as _slf:
                csv.writer(_slf).writerow(['service', 'resource', 'check', 'duration_s'])
            Config.set('slow_log_path', slow_log_path)
    except Exception as _e:
        _warn(f"Could not initialize slow_checks.log: {_e}")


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


def prepareForkDir():
    """Create __fork/, remove old *.json and all.csv, start an empty tail.txt."""
    directory = '__fork'
    if not os.path.exists(directory):
        os.mkdir(directory)

    files_in_directory = os.listdir(directory)
    filtered_files = [file for file in files_in_directory if (file.endswith(".json") or file=='all.csv')]
    for file in filtered_files:
        path_to_file = os.path.join(directory, file)
        os.remove(path_to_file)

    with open(directory + '/tail.txt', 'w') as fp:
        pass


def buildScanInputs(services, regions, filters):
    """scanByService arguments, one per service: iam first, s3 last."""
    special_services = {'iam', 's3'}
    input_ranges = {}

    ## Make IAM and S3 to be separate pool
    if 'iam' in services:
        input_ranges['iam'] = ('iam', regions, filters)

    input_ranges.update({service: (service, regions, filters) for service in services if service not in special_services})

    if 's3' in services:
        input_ranges['s3'] = ('s3', regions, filters)

    return list(input_ranges.values())


def runScans(input_ranges, sequential, workerCounts):
    if sequential:
        # Run sequentially to avoid macOS hanging issues
        for input_range in input_ranges:
            Screener.scanByService(*input_range)
    else:
        # Run in parallel (default behavior)
        pool = Pool(processes=int(workerCounts))
        pool.starmap(Screener.scanByService, input_ranges)
        pool.close()


def newCustomPage(services):
    """Initialize CustomPage for cost optimization and other custom features."""
    customPage = CustomPage()
    _info(f"CustomPage initialized with pages: {customPage.getRegistrar()}")

    # Reset CustomPage output for clean start
    for service in services:
        customPage.resetOutput(service)
    return customPage


def summarizeScan(overallTimeStart):
    """Read __fork/ results; store and print the totals.
    Returns (contexts, serviceStat, hasGlobal)."""
    contexts = {}
    serviceStat = {}
    scanned = {
        'resources': 0,
        'rules': 0,
        'exceptions': 0,
        'timespent': 0
    }

    hasGlobal = collect_fork_results(contexts, serviceStat, scanned)

    timespent = round(time.time() - overallTimeStart, 3)
    scanned['timespent'] = timespent
    Config.set('SCREENER-SUMMARY', scanned)

    print("Total Resources scanned: " + str(number_format(scanned['resources'])) + " | No. Rules executed: " + str(number_format(scanned['rules'])))
    print("Time consumed (seconds): " + str(timespent))
    return contexts, serviceStat, hasGlobal


def clearOldOutputs(acctDir):
    """Remove the account's old error.txt / all.csv, adminlte/aws/*XX/ folders
    and output.zip; leaves the current folder at ROOT_DIR."""
    filetodel = acctDir + '/error.txt'
    if os.path.exists(filetodel):
        os.remove(filetodel)

    filetodel = acctDir + '/all.csv'
    if os.path.exists(filetodel):
        os.remove(filetodel)

    directory = _C.ADMINLTE_DIR
    files_in_directory = os.listdir(directory)
    filtered_folders = [folder for folder in files_in_directory if folder.endswith("XX")]
    for folder in filtered_folders:
        path_to_folder = os.path.join(directory, folder)
        shutil.rmtree(path_to_folder)

    os.chdir(_C.ROOT_DIR)
    filetodel = _C.ROOT_DIR + '/output.zip'
    if os.path.exists(filetodel):
        os.remove(filetodel)


def generateOutput(contexts, serviceStat, hasGlobal, regions, frameworks, enableEnrichment):
    """Cloudscape index.html when built, AdminLTE otherwise; the legacy
    generator if that fails."""
    from utils.OutputGenerator import OutputGenerator

    Config.set('cli_services', serviceStat)
    Config.set('cli_regions', regions)
    Config.set('cli_frameworks', frameworks)

    run_content_enrichment(enableEnrichment, ENRICHMENT_CATEGORIES, ENRICHMENT_TIMEOUT, serviceStat, contexts)

    generator = OutputGenerator()

    try:
        generator.generate(contexts, regions, frameworks)
    except Exception as e:
        _warn(f"Output generation failed: {e}")
        # Fallback to old method if OutputGenerator fails
        _warn("Falling back to legacy output generation...")
        uploadToS3 = False
        Screener.generateScreenerOutput(contexts, hasGlobal, regions, uploadToS3)


def moveForkLogs(acctDir):
    """Remove __fork/tail.txt; move __fork/error.txt and all.csv into the account folder."""
    filetodel = _C.FORK_DIR + '/tail.txt'
    if os.path.exists(filetodel):
        os.remove(filetodel)

    src = _C.FORK_DIR + '/error.txt'
    if os.path.exists(src):
        dest = acctDir + '/error.txt'
        os.rename(src, dest)

    src = _C.FORK_DIR + '/all.csv'
    if os.path.exists(src):
        dest = acctDir + '/all.csv'
        os.rename(src, dest)


def scanAndReport(services, regions, frameworks, opts, enableEnrichment):
    """Scan every service for the current account and write its report."""
    overallTimeStart = time.time()
    prepareForkDir()
    runScans(buildScanInputs(services, regions, opts['filters']), opts['sequential'], opts['workerCounts'])

    customPage = newCustomPage(services)
    contexts, serviceStat, hasGlobal = summarizeScan(overallTimeStart)
    process_custom_pages(customPage, services, opts['disable_custom_pages'])

    acctDir = Config.get('HTML_ACCOUNT_FOLDER_FULLPATH')
    clearOldOutputs(acctDir)
    generateOutput(contexts, serviceStat, hasGlobal, regions, frameworks, enableEnrichment)
    moveForkLogs(acctDir)


def packageOutput():
    """Zip adminlte/ into output.zip and say where it is."""
    adminlteDir = _C.ADMINLTE_ROOT_DIR
    shutil.make_archive('output', 'zip', adminlteDir)

    print("Pages generated, download \033[1;42moutput.zip\033[0m to view")
    print("CloudShell user, you may use this path: \033[1;42m =====> \033[0m " + os.path.join(_C.ROOT_DIR, 'output.zip') + " \033[1;42m <===== \033[0m")


def printSlowChecksSummary():
    """Summarize slow-checks log if any entries beyond the header were written."""
    _slow_log_path = Config.get('slow_log_path')
    if _slow_log_path and os.path.exists(_slow_log_path):
        try:
            with open(_slow_log_path, 'r', encoding='utf-8') as _slf:
                _n_slow = max(0, sum(1 for _ in _slf) - 1)  # exclude header
            if _n_slow > 0:
                print("Performance report: {} slow checks logged to {}".format(_n_slow, _slow_log_path))
        except Exception:
            pass  # nosec B110 — slow-check log init is best-effort


def printCompletion(scriptStartTime, log_filepath):
    scriptTimeSpent = round(time.time() - scriptStartTime, 3)
    print("@ Thank you for using {}, script spent {}s to complete @".format(Config.ADVISOR['TITLE'], scriptTimeSpent))

    # Log completion
    print("=" * 50)
    print(f"=== Service Screener v2 - Scan Completed ===")
    print(f"Total execution time: {scriptTimeSpent}s")
    print(f"Log saved to: {log_filepath}")
    print(f"Completed at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 50)


def main():
    scriptStartTime = time.time()
    cliOptions = ArguParser.Load()

    # Setup logging to capture all output to timestamped log file
    log_filepath = setup_logging()

    opts = parseOptions(cliOptions)
    enableEnrichment = enrichmentEnabled(opts)
    awsOptions = initConfig(opts, cliOptions)
    defaultBoto3, boto3args = defaultSession(cliOptions, opts['debug'])
    rolesCred = resolveAccounts(cliOptions, opts['crossAccounts'])
    clearOldAccountFolders()

    acctLoop = 0
    cfnTrailObj = CfnTrail()

    for acctId, cred in rolesCred.items():
        acctLoop = acctLoop + 1
        isFirst = acctLoop == 1

        useAccountSession(acctId, cred, defaultBoto3, boto3args)
        Config.set('scanned', {'resources': 0, 'rules': 0, 'exceptions': 0})
        # The region confirmation prompt is for the first account only.
        services, regions = resolveScope(cliOptions, not isFirst, opts['debug'])
        if isFirst:
            startCheckpoint(services, regions, rolesCred, opts)

        frameworks = parseFrameworks(cliOptions)
        acctInfo = loadAccountInfo(awsOptions, regions, opts['debug'])
        printCostExplorerLine(services, opts['disable_custom_pages'])
        runScanRoleCheck(acctInfo, opts['skip_role_check'])
        initSlowChecksLog()
        if isFirst:
            setAccountList(acctId, acctInfo, rolesCred)

        mpeid = readMpeId(cliOptions)
        if opts['testmode'] == False:
            createAuditMarker(cfnTrailObj, mpeid)

        scanAndReport(services, regions, frameworks, opts, enableEnrichment)

    packageOutput()
    printSlowChecksSummary()
    printCompletion(scriptStartTime, log_filepath)


if __name__ == '__main__':
    main()
