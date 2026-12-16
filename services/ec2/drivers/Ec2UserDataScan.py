"""Credential pattern scan for EC2 user data (instances and launch templates).

Only the pattern *labels* are ever returned - matched values are never echoed
into results, reports or logs.

Patterns are deliberately narrow to keep false positives low:
- AWS access key IDs: AKIA/ASIA followed by exactly 16 upper-case alphanumerics.
- AWS secret access key: an aws_secret_access_key / secretAccessKey style name
  assigned a 40-character literal (variable references such as $VAR or
  $(aws secretsmanager ...) do not match).
- PEM private keys: any '-----BEGIN ... PRIVATE KEY-----' header.
- Passwords: password / passwd assigned a literal of 4+ characters; values that
  start with $, %, {, < (variable / template / placeholder references) do not match.
  Boolean / null values (true/false/yes/no/null/none/...) and the cloud-init key
  'lock_passwd' (a boolean account-lock flag) are not credentials and do not match.
"""
import base64
import binascii
import gzip
import io
import re

# Boolean / null-like values are settings, not credentials (e.g. cloud-init
# 'lock_passwd: false', 'password: null').
_NON_SECRET_VALUES = r'(?:true|false|yes|no|null|none|nil|on|off|disabled?|enabled?)'

PATTERNS = (
    ('AWS access key ID', re.compile(r'(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])')),
    ('AWS secret access key', re.compile(
        r'(?i)(?:aws_?)?secret_?access_?key["\']?\s*[:=]\s*["\']?[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])')),
    ('private key (PEM)', re.compile(r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----')),
    ('password literal', re.compile(
        r'(?i)(?<![a-z])(?<!lock_)(?:password|passwd)["\']?\s*[:=]\s*["\']?(?![$%{<\s"\'`])'
        r'(?!' + _NON_SECRET_VALUES + r'(?:[\s"\'`;,]|$))[^\s"\'`;]{4,}')),
)

# EC2 user data is limited to 16 KB before base64; bound decompression anyway.
_MAX_TEXT = 1024 * 1024


def decodeUserData(value):
    """Base64 user data (as returned by DescribeInstanceAttribute /
    DescribeLaunchTemplateVersions) -> text. gzip-compressed user data (supported
    by cloud-init) is decompressed. Returns '' for empty input."""
    if not value:
        return ''
    raw = value.encode() if isinstance(value, str) else value
    try:
        data = base64.b64decode(raw, validate=False)
    except (binascii.Error, ValueError):
        data = raw
    if data[:2] == b'\x1f\x8b':
        try:
            with gzip.GzipFile(fileobj=io.BytesIO(data)) as f:
                data = f.read(_MAX_TEXT)
        except (OSError, EOFError):
            pass
    return data[:_MAX_TEXT].decode('utf-8', errors='replace')


def findSecrets(text):
    """List of pattern labels found in text (never the matched values)."""
    if not text:
        return []
    return [label for label, rx in PATTERNS if rx.search(text)]


def findSecretsInPairs(pairs):
    """[(key, labels)] for the (key, value) pairs that hold a credential:
    findSecrets(value) for credential material in the value itself, plus a
    '<word> literal' label when the key names a credential (cloudformation
    secretNameWord: 'DbPassword', '--api_key', 'GitHubToken') and the value
    is a literal, not a reference ({{resolve:...}}, ARN, secret path, flag).
    Only keys and labels are returned, never a value. Non-string values are
    skipped."""
    ## Imported here: CloudformationStack imports this module.
    from services.cloudformation.drivers.CloudformationStack import secretNameWord, _looksLikeNonSecretValue
    out = []
    for key, value in pairs:
        if not isinstance(value, str) or not value.strip():
            continue
        labels = findSecrets(value)
        word = secretNameWord(key)
        ## '$VAR', '${stageVariables.x}', '$$.Task.Token': a reference, not a literal
        ## (same rule as the 'password literal' pattern above).
        isRef = value.lstrip().startswith('$')
        if word and not isRef and not _looksLikeNonSecretValue(word, value) and f'{word} literal' not in labels:
            labels.append(f'{word} literal')
        if labels:
            out.append((key, labels))
    return out


def describeSecretPairs(found, limit=5):
    """'key (label, ...)' list for findSecretsInPairs() output, capped."""
    parts = [f"{key} ({', '.join(labels)})" for key, labels in found[:limit]]
    if len(found) > limit:
        parts.append(f'+{len(found) - limit} more')
    return ', '.join(parts)
