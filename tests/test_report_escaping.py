"""AWS-sourced text (resource names, regions, finding messages) is written into
the HTML reports as text. Normal names render exactly as before."""
import json
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
sys.path.insert(0, ROOT)

from services.PageBuilder import PageBuilder, escapeFindingValue  # noqa: E402
from frameworks.Framework import Framework  # noqa: E402
from utils.OutputGenerator import OutputGenerator, _jsonForScript  # noqa: E402

TAG = "<img src=x data-t=1>"
ESCAPED_TAG = "&lt;img src=x data-t=1&gt;"


def _pb(service='ec2'):
    pb = PageBuilder.__new__(PageBuilder)
    pb.service = service
    pb.idPrefix = service + '-'
    return pb


def _summary(resources):
    return {'__affectedResources': resources, '^description': 'Desc'}


# ---- Cloudscape data <script> ----

def test_script_json_has_no_markup_and_round_trips():
    data = {'name': '</script><script>x()</script>', 'amp': 'a&b', 'n': [1, None, True]}
    out = _jsonForScript(data)
    assert '<' not in out and '>' not in out and '&' not in out
    assert json.loads(out) == data


def test_script_json_normal_data_unchanged():
    data = {'ec2': {'summary': {'SGAllOpen': {'__affectedResources': {'us-east-1': ['sg-0abc']}}}}}
    assert _jsonForScript(data) == json.dumps(data, separators=(',', ':'))


def test_embed_data_keeps_one_script_block(tmp_path, monkeypatch):
    import constants as _C
    dist = tmp_path / 'cloudscape-ui' / 'dist'
    dist.mkdir(parents=True)
    (dist / 'index.html').write_text('<html><head></head><body></body></html>', encoding='utf-8')
    out = tmp_path / 'out'
    out.mkdir()
    data = {'ec2': {'name': '</script><script>x()</script>'}}
    (out / 'api-full.json').write_text(json.dumps(data), encoding='utf-8')
    monkeypatch.setattr(_C, 'ROOT_DIR', str(tmp_path))

    og = OutputGenerator.__new__(OutputGenerator)
    og.html_folder = str(out)
    og.account_id = '111111111111'
    og._embed_data()

    page = (out / 'index.html').read_text(encoding='utf-8')
    assert page.count('<script>') == 1 and page.count('</script>') == 1
    body = re.search(r'window.__REPORT_DATA__ = (.*?);\n', page).group(1)
    assert json.loads(body) == data


# ---- AdminLTE service page ----

def test_summary_card_escapes_resource_and_region():
    html = _pb().generateSummaryCardContent(_summary({'us-east-1<b>': [TAG, "a'b"]}))
    assert TAG not in html
    assert ESCAPED_TAG in html
    assert 'us-east-1&lt;b&gt;' in html
    assert "href='#ec2-a%27b'" in html


def test_summary_card_keeps_root_user_bold():
    # services/iam/Iam.py names the root user 'User::<b>root_id</b>'.
    html = _pb().generateSummaryCardContent(_summary({'GLOBAL': ['User::<b>root_id</b>', '<b onclick=x>y']}))
    assert '>User::<b>root_id</b></a>' in html
    assert '&lt;b onclick=x&gt;y' in html


def test_summary_card_normal_names_unchanged():
    html = _pb().generateSummaryCardContent(_summary({'us-east-1': ['i-0abc', 'arn:aws:iam::111111111111:role/r1']}))
    assert ("<dd class='detail-regions'>us-east-1: <a href='#ec2-i-0abc'>i-0abc</a> | "
            "<a href='#ec2-arn:aws:iam::111111111111:role/r1'>arn:aws:iam::111111111111:role/r1</a></dd>") in html


def test_finding_value_escaped_but_br_and_b_kept():
    assert escapeFindingValue(f"Bus '{TAG}' is open<br>see docs") == \
        f"Bus &#x27;{ESCAPED_TAG}&#x27; is open<br>see docs"
    assert escapeFindingValue("<b>42</b> days passed") == "<b>42</b> days passed"
    assert escapeFindingValue("a<br/>b<BR />c") == "a<br>b<BR>c"
    assert escapeFindingValue("<b onclick=x>") == "&lt;b onclick=x&gt;"
    assert escapeFindingValue(5) == "5"


def test_table_escapes_finding_value():
    row = _pb().generateTable({'Chk': {'criticality': 'L', 'value': TAG, 'shortDesc': 'S'}})
    assert TAG not in row and f"<td>{ESCAPED_TAG}</td>" in row


def test_table_normal_value_unchanged():
    row = _pb().generateTable({'Chk': {'criticality': 'L', 'value': 'Stage name: prod<br>dev', 'shortDesc': 'S'}})
    assert row == "<tr>\n<td>Chk</td>\n<td>Stage name: prod<br>dev</td>\n<td>S</td>\n</tr>"


class _Reporter:
    def __init__(self, detail):
        self._d = detail

    def getDetail(self):
        return self._d


def test_detail_card_escapes_identifier():
    pb = _pb()
    pb.reporter = _Reporter({'us-east-1': {f"Cluster::{TAG}": {'Chk': {'criticality': 'L', 'value': 'v', 'shortDesc': 's'}}}})
    pb.addJS = lambda s: None
    html = "\n".join(pb.buildContentDetail_default())
    assert TAG not in html
    assert ESCAPED_TAG in html


# ---- Framework pages ----

def test_framework_affected_resources_escaped():
    fw = Framework.__new__(Framework)
    html = fw.formatCheckAndLinks([{'c': 'X', 'd': 'desc', 'r': {'us-east-1': [TAG, 'web&db']}, 'l': ''}])[0]
    assert TAG not in html
    assert f"<li><b>[us-east-1]</b>{ESCAPED_TAG}, web&amp;db</li>" in html


def test_framework_root_user_bold():
    fw = Framework.__new__(Framework)
    html = fw.formatCheckAndLinks([{'c': 'X', 'd': 'desc', 'r': {'GLOBAL': ['User::<b>root_id</b>']}, 'l': ''}])[0]
    assert "<li><b>[GLOBAL]</b>User::<b>root_id</b></li>" in html


def test_framework_normal_names_unchanged():
    fw = Framework.__new__(Framework)
    html = fw.formatCheckAndLinks([{'c': 'X', 'd': 'desc', 'r': {'us-east-1': ['i-0abc', 'i-0def']}, 'l': ''}])[0]
    assert "<li><b>[us-east-1]</b>i-0abc, i-0def</li>" in html


def test_wafs2027_affected_resources_escaped():
    from frameworks.WAFS2027.WAFS2027 import WAFS2027, CHECK_FAIL
    fw = WAFS2027.__new__(WAFS2027)
    html = fw.formatCheckAndLinks([{'c': 'X', 'd': 'desc', 'o': CHECK_FAIL,
                                    'r': {'us-east-1': [TAG, 'i-0abc']}, 'l': ''}])[0]
    assert TAG not in html
    assert f"<li><b>[us-east-1]</b>{ESCAPED_TAG}, i-0abc</li>" in html
