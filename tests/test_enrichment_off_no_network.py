"""With content enrichment off, generateOutput() must not load the
ContentEnrichment package (it imports requests and feedparser) and must not
open a network connection. Runs in a fresh interpreter so sys.modules is clean."""
import os
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))

PROBE = r'''
import socket, sys, types

def _noNetwork(*a, **k):
    raise AssertionError('network call with enrichment off')
socket.socket.connect = _noNetwork
socket.create_connection = _noNetwork

class _Gen:
    def generate(self, contexts, regions, frameworks):
        pass
fake = types.ModuleType('utils.OutputGenerator')
fake.OutputGenerator = _Gen
sys.modules['utils.OutputGenerator'] = fake

import main
from utils.Config import Config
main.generateOutput({}, {'ec2': {}}, False, ['us-east-1'], [], False)

loaded = [m for m in ('requests', 'feedparser', 'utils.ContentEnrichment') if m in sys.modules]
assert not loaded, loaded
assert Config.get('content_enrichment_enabled') is False
assert Config.get('enriched_content_data') == '{"contentData": {}, "metadata": {}, "userPreferences": {}}'
print('OK')
'''


def test_enrichment_off_loads_no_fetcher_and_makes_no_network_call():
    r = subprocess.run([sys.executable, '-c', PROBE], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip().endswith('OK')
