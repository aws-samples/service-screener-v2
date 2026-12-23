"""AWS-sourced text on the Findings, Trusted Advisor and GuardDuty pages is
written into the HTML as text. Our own markup (badges, icons, links) stays."""
import os
import sys
from types import SimpleNamespace

import openpyxl

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from utils.CustomPage.Pages.Findings.FindingsPageBuilder import FindingsPageBuilder  # noqa: E402
from utils.CustomPage.Pages.TA.TAPageBuilder import TAPageBuilder  # noqa: E402
from services.guardduty.GuarddutypageBuilder import GuarddutypageBuilder  # noqa: E402

TAG = "<img src=x onerror=alert(1)>"
ESC = "&lt;img src=x onerror=alert(1)&gt;"


# ---- Findings page (CPFindings.html) ----

def _findings(rows, sheet='apigateway'):
    wb = openpyxl.Workbook()
    wb.active.title = 'Info'
    ws = wb.create_sheet(sheet)
    ws.append(['Region', 'Check', 'Type', 'ResourceID', 'Severity', 'Status'])
    for r in rows:
        ws.append(r)
    fb = FindingsPageBuilder.__new__(FindingsPageBuilder)
    fb.wb = wb
    return fb


def test_findings_resource_id_escaped():
    fb = _findings([['us-east-1', 'ResourcePolicy', 'Security', 'API::xss' + TAG, 'High', 'New']])
    out = fb.genTableHTML('t', filter_suppressed=False)
    assert TAG not in out
    assert '<td>API::xss' + ESC + '</td>' in out


def test_findings_root_user_bold():
    # services/iam/Iam.py names the root user 'User::<b>root_id</b>'.
    fb = _findings([['GLOBAL', 'rootMfaActive', 'Security', 'User::<b>root_id</b>', 'High', 'New'],
                    ['GLOBAL', 'C', 'S', 'x<b onclick=y>', 'High', 'New']], sheet='iam')
    out = fb.genTableHTML('t', filter_suppressed=False)
    assert '<td>User::<b>root_id</b></td>' in out
    assert '<td>x&lt;b onclick=y&gt;</td>' in out


def test_findings_sheet_name_and_title_escaped():
    fb = _findings([['us-east-1', 'C', 'S', 'r', 'High', 'New']], sheet='s<b>x')
    fb.wb['s<b>x'].cell(row=1, column=4).value = 'Res<i>ID'
    out = fb.genTableHTML('t')
    assert '<td>s&lt;b&gt;x</td>' in out
    assert '<th>Res&lt;i&gt;ID</th>' in out


def test_findings_normal_row_unchanged():
    fb = _findings([['us-east-1', 'SGAllOpen', 'Security', 'sg-0abc', 'High', 'New']], sheet='ec2')
    out = fb.genTableHTML('t', filter_suppressed=False)
    assert ("<tr><td>ec2</td><td>us-east-1</td><td>SGAllOpen</td><td>Security</td>"
            "<td>sg-0abc</td><td>High</td><td>New</td></tr>") in out


# ---- Trusted Advisor page ----

def _ta(rows, head=None, error=''):
    head = head or ["Services", "Findings", "# Error", "# Warning", "# OK", "Last Updated"]
    tb = TAPageBuilder.__new__(TAPageBuilder)
    tb.data = SimpleNamespace(taError=error, taFindings={'SECURITY': [rows, head, {'Error': 1, 'Warning': 0, 'OK': 0}]})
    tb.hasError = bool(error)
    return tb, head


def _taRow(name, service='EC2', desc='d'):
    badge = "<span class='badge badge-danger'>ERROR</span>"
    return [service, f"{badge} {name} <i>(Source: trustedadvisor_api)</i>", '1', '0', '0', '2026-01-01 00:00:00 UTC', desc]


def test_ta_cells_escaped_badge_kept():
    tb, head = _ta([_taRow('Name' + TAG, service='S' + TAG, desc='D' + TAG)])
    out = tb.formatOutput('SECURITY', head, tb.data.taFindings['SECURITY'][0])
    assert TAG not in out
    assert "<td><span class='badge badge-danger'>ERROR</span> Name" + ESC + " <i>(Source: trustedadvisor_api)</i></td>" in out
    assert '<td>S' + ESC + '</td>' in out
    assert 'D' + ESC + '</p>' in out


def test_ta_cell_without_badge_fully_escaped():
    tb, head = _ta([])
    row = ['EC2', "<span class='badge badge-x' onclick=y>A</span> n", '1', '0', '0', 't', 'd']
    out = tb.formatOutput('SECURITY', head, [row])
    assert 'onclick=y>' not in out


def test_ta_error_escaped():
    tb, _ = _ta([], error='Error: TA ' + TAG)
    assert tb.buildContentSummary_customPage() == ['<span>Error: TA ' + ESC + '</span>']


def test_ta_normal_row_unchanged():
    tb, head = _ta([_taRow('Amazon EC2 Reserved Instance Lease Expiration')])
    out = tb.formatOutput('SECURITY', head, tb.data.taFindings['SECURITY'][0])
    assert ("<td><span class='badge badge-danger'>ERROR</span> Amazon EC2 Reserved Instance Lease Expiration"
            " <i>(Source: trustedadvisor_api)</i></td><td>1</td>") in out


# ---- GuardDuty page ----

def _gd():
    gb = GuarddutypageBuilder.__new__(GuarddutypageBuilder)
    gb.findingsLink = {}
    return gb


def test_guardduty_finding_title_and_id_escaped():
    gb = _gd()
    topic = 'Recon:EC2/PortProbeUnprotectedPort'
    gb.findingsLink['EC2' + topic] = 'https://docs.aws.amazon.com/guardduty/'
    item = {'region': 'us-east-1', 'Count': 3, 'Title': 'Port probed on ' + TAG,
            'days': 2, 'Id': 'id' + TAG, 'isArchived': False, 'failResolvedAfterXDays': False}
    out = gb._buildFindingsList('High Severity', [{'EC2': {topic: [item]}}])
    assert TAG not in out
    assert 'us-east-1: (3), Port probed on ' + ESC + ' | <small>(2 days ago), id' + ESC + '</small>' in out
    # link from repo config is kept
    assert "href='https://docs.aws.amazon.com/guardduty/'>" + topic + '</a>' in out


def test_guardduty_settings_region_escaped():
    gb = _gd()
    gb.statSummary = {'services': {'EC2': 0}}
    gb.settings = {'us-east-1' + TAG: {'Total': 0}}
    gb.reporter = SimpleNamespace(getDetail=lambda: {}, cardSummary={})
    gb.generateBarChart = lambda *a, **k: ''
    gb.generateDonutPieChart = lambda *a, **k: ''
    gb.getHtmlId = lambda x: x
    out = ''.join(gb.buildContentSummary())
    assert TAG not in out
    assert '<td>us-east-1' + ESC + '</td>' in out
