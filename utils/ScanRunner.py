"""What one account's scan covers and how it runs: services and regions,
the checkpoint, the worker pool, the __fork/ totals and the custom pages."""
import locale
import time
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

from utils.Config import Config
from utils.Checkpoint import Checkpoint
from utils.ArguParser import ArguParser
from utils import ForkResults
from utils import CostExplorer
from utils.AccountTargets import exitOnCredentialError
from utils.Tools import _info, _warn
from utils.AwsRegionSelector import AwsRegionSelector
from Screener import Screener
from utils.CustomPage.CustomPage import CustomPage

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


def printCostExplorerLine(services, disable_custom_pages):
    ceLine = CostExplorer.startLine(services, not disable_custom_pages)
    if ceLine:
        _info(ceLine, alwaysPrint=True)
        print("")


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


def newCustomPage(services):
    """Initialize CustomPage for cost optimization and other custom features."""
    customPage = CustomPage()
    _info(f"CustomPage initialized with pages: {customPage.getRegistrar()}")

    # Reset CustomPage output for clean start
    for service in services:
        customPage.resetOutput(service)
    return customPage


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
