"""Run options: the CLI flags main() acts on, normalised, and the run-wide
Config keys they set."""
import constants as _C
from utils.Config import Config
from utils.SuppressionsManager import SuppressionsManager


def isTrue(value):
    """True when a CLI flag value means "on".

    Accepts a real True or any value in constants.CLI_TRUE_KEYWORD_ARRAY
    ('yes', 'y', 'true', '1', 1). The match is exact and case-sensitive, the
    same as the checks it replaces, so 'True' and 'YES' stay False.
    Everything else (None, False, '', '0', 'no', 'false', ...) is False.
    """
    return value is True or value in _C.CLI_TRUE_KEYWORD_ARRAY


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
