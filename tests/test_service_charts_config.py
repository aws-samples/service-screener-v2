"""Service.chartsConfig is per service object.

It used to be a class attribute, so every service a Pool worker scanned shared one
dict: EC2's 'EC2 Instance Utilization' chart config showed up in the charts of the
services scanned after it (and in __fork/<service>.charts.json, then the report).
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from utils.Config import Config  # noqa: E402
from services.Service import Service  # noqa: E402

pytestmark = pytest.mark.filterwarnings("ignore::pytest.PytestUnraisableExceptionWarning")


class Ec2(Service):
    pass


class Sqs(Service):
    pass


@pytest.fixture(autouse=True)
def _cfg():
    Config.init()
    Config.set('ssBoto', object())
    yield
    Config.init()


def test_charts_set_on_one_service_do_not_show_on_another():
    ec2 = Ec2('us-east-1')
    ec2.setChartsType({'EC2 Instance Utilization': 'pie'})
    ec2.setChartData({'EC2 Instance Utilization': {'Over Provisioned': 1}})
    ec2.processChartData()

    sqs = Sqs('us-east-1')
    assert sqs.getChart() == {'config': {}, 'data': {}}
    assert ec2.getChart()['config'] == {
        'EC2 Instance Utilization': {'chartType': 'pie', 'legends': ['Over Provisioned']}}

    # Two objects of the same class (two Regions) do not share either.
    ec2b = Ec2('eu-west-1')
    assert ec2b.chartsConfig == {}
    ec2b.setChartConfig('Other', 'bar', ['a'], [1])
    assert 'Other' not in ec2.chartsConfig
    assert 'chartsConfig' not in vars(Service)
