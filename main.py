"""Service Screener entry point: python3 main.py [flags]. Runs the steps in
utils/RunOptions, AccountTargets, ScanRunner and RunWorkspace in order."""
import time

from utils.Config import Config
from utils.ArguParser import ArguParser
from utils.CfnTrail import CfnTrail
from utils.Tools import _warn
from Screener import Screener
from utils import RunOptions
from utils import AccountTargets
from utils import ScanRunner
from utils import RunWorkspace
# Not inside utils/ContentEnrichment/: that package's __init__ imports requests
# and feedparser, which main loads only when enrichment runs.
from utils import ContentEnrichmentRunner
# main.Pool is part of the contract (tests/test_main_guard.py): fork on Linux.
from utils.ScanRunner import Pool  # noqa: F401


def generateOutput(contexts, serviceStat, hasGlobal, regions, frameworks, enableEnrichment):
    """Cloudscape index.html when built, AdminLTE otherwise; the legacy
    generator if that fails."""
    from utils.OutputGenerator import OutputGenerator

    Config.set('cli_services', serviceStat)
    Config.set('cli_regions', regions)
    Config.set('cli_frameworks', frameworks)

    ContentEnrichmentRunner.run_content_enrichment(enableEnrichment, ContentEnrichmentRunner.ENRICHMENT_CATEGORIES, ContentEnrichmentRunner.ENRICHMENT_TIMEOUT, serviceStat, contexts)

    generator = OutputGenerator()

    try:
        generator.generate(contexts, regions, frameworks)
    except Exception as e:
        _warn(f"Output generation failed: {e}")
        # Fallback to old method if OutputGenerator fails
        _warn("Falling back to legacy output generation...")
        uploadToS3 = False
        Screener.generateScreenerOutput(contexts, hasGlobal, regions, uploadToS3)


def scanAndReport(services, regions, frameworks, opts, enableEnrichment):
    """Scan every service for the current account and write its report."""
    overallTimeStart = time.time()
    RunWorkspace.prepareForkDir()
    ScanRunner.runScans(ScanRunner.buildScanInputs(services, regions, opts['filters']), opts['sequential'], opts['workerCounts'])

    customPage = ScanRunner.newCustomPage(services)
    contexts, serviceStat, hasGlobal = ScanRunner.summarizeScan(overallTimeStart)
    ScanRunner.process_custom_pages(customPage, services, opts['disable_custom_pages'])

    acctDir = Config.get('HTML_ACCOUNT_FOLDER_FULLPATH')
    RunWorkspace.clearOldOutputs(acctDir)
    generateOutput(contexts, serviceStat, hasGlobal, regions, frameworks, enableEnrichment)
    RunWorkspace.moveForkLogs(acctDir)


def main():
    scriptStartTime = time.time()
    cliOptions = ArguParser.Load()

    # Setup logging to capture all output to timestamped log file
    log_filepath = RunWorkspace.setup_logging()

    opts = RunOptions.parseOptions(cliOptions)
    enableEnrichment = RunOptions.enrichmentEnabled(opts)
    awsOptions = RunOptions.initConfig(opts, cliOptions)
    defaultBoto3, boto3args = AccountTargets.defaultSession(cliOptions, opts['debug'])
    rolesCred = AccountTargets.resolveAccounts(cliOptions, opts['crossAccounts'])
    RunWorkspace.clearOldAccountFolders()

    acctLoop = 0
    cfnTrailObj = CfnTrail()

    for acctId, cred in rolesCred.items():
        acctLoop = acctLoop + 1
        isFirst = acctLoop == 1

        AccountTargets.useAccountSession(acctId, cred, defaultBoto3, boto3args)
        Config.set('scanned', {'resources': 0, 'rules': 0, 'exceptions': 0})
        # The region confirmation prompt is for the first account only.
        services, regions = ScanRunner.resolveScope(cliOptions, not isFirst, opts['debug'])
        if isFirst:
            ScanRunner.startCheckpoint(services, regions, rolesCred, opts)

        frameworks = ScanRunner.parseFrameworks(cliOptions)
        acctInfo = AccountTargets.loadAccountInfo(awsOptions, regions, opts['debug'])
        ScanRunner.printCostExplorerLine(services, opts['disable_custom_pages'])
        AccountTargets.runScanRoleCheck(acctInfo, opts['skip_role_check'])
        RunWorkspace.initSlowChecksLog()
        if isFirst:
            AccountTargets.setAccountList(acctId, acctInfo, rolesCred)

        mpeid = AccountTargets.readMpeId(cliOptions)
        if opts['testmode'] == False:
            AccountTargets.createAuditMarker(cfnTrailObj, mpeid)

        scanAndReport(services, regions, frameworks, opts, enableEnrichment)

    RunWorkspace.packageOutput()
    RunWorkspace.printSlowChecksSummary()
    RunWorkspace.printCompletion(scriptStartTime, log_filepath)


if __name__ == '__main__':
    main()
