import constants as _C


def isTrue(value):
    """True when a CLI flag value means "on".

    Accepts a real True or any value in constants.CLI_TRUE_KEYWORD_ARRAY
    ('yes', 'y', 'true', '1', 1). The match is exact and case-sensitive, the
    same as the checks it replaces, so 'True' and 'YES' stay False.
    Everything else (None, False, '', '0', 'no', 'false', ...) is False.
    """
    return value is True or value in _C.CLI_TRUE_KEYWORD_ARRAY
