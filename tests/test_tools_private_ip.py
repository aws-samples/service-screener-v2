"""utils.Tools.checkIsPrivateIp judges the whole CIDR, and bad input gives ValueError.

It used to look only at the first address of the range, so 192.0.0.0/8 and
10.0.0.0/7 (both covering public space) passed as private and the RDS
SecurityGroupIPRangeNotPrivateCidr check missed them. Bad input raised
NameError (an undefined variable in the error message) instead of ValueError.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils.Tools import checkIsPrivateIp  # noqa: E402


@pytest.mark.parametrize('cidr, private', [
    ('10.0.0.0/8', True), ('10.1.2.3/32', True), ('10.1.2.3', True), ('10.1.2.3/8', True),
    ('172.16.0.0/12', True), ('192.168.1.0/24', True),
    ('0.0.0.0/0', False), ('0.0.0.0/1', False), ('8.8.8.8/32', False),
    ('192.0.0.0/8', False), ('10.0.0.0/7', False), ('172.0.0.0/8', False),
    ('172.31.5.0/24', True), ('172.32.0.0/16', False), ('100.64.0.0/10', False),
    ('::/0', False), ('fc00::/7', True), ('2600::/16', False),
])
def test_private_judges_whole_range(cidr, private):
    assert checkIsPrivateIp(cidr) is private


def test_invalid_input_raises_value_error():
    with pytest.raises(ValueError, match='not-an-ip'):
        checkIsPrivateIp('not-an-ip')
