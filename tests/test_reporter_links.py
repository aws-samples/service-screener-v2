"""Rule "ref" links rendered through Reporter.getSummary -> PageBuilder card get
target=_blank and rel=noopener noreferrer nofollow when external."""

from bs4 import BeautifulSoup

import utils.Config as cfg
from services.PageBuilder import PageBuilder
from services.Reporter import Reporter
from utils.ExcelBuilder import ExcelBuilder

REFS = [
    '[AWS docs]<https://docs.aws.amazon.com/x.html>',
    '[CDN]<//cdn.example.com/y>',
    '[Local]<other.html#z>',
]


def _reporter():
    rep = Reporter.__new__(Reporter)   # skip __init__: it reads service JSON files
    rep.service = 'demo'
    rep.warningList = []
    rep.findingsCount = 0
    # One active and one suppressed check: both ref paths in getSummary.
    rep.summary = {'activeCheck': {'r1': 1}}
    rep.summaryRegion = {'activeCheck': {}}
    rep.suppressedSummary = {'suppressedCheck': {'r2': 1}}
    rep.suppressedSummaryRegion = {'suppressedCheck': {}}
    rep.config = {c: {'^description': 'd {$COUNT}', 'category': 'S', 'criticality': 'H',
                      'ref': list(REFS)} for c in ('activeCheck', 'suppressedCheck')}
    return rep


def _anchors(html):
    return {a.get_text(): a for a in BeautifulSoup(html, 'html.parser').find_all('a')}


def test_reporter_ref_links_are_hardened(monkeypatch):
    monkeypatch.setattr(cfg, 'dashboard', {}, raising=False)
    rep = _reporter()
    rep.getSummary()

    for summary in (rep.cardSummary['activeCheck'], rep.suppressedCardSummary['suppressedCheck']):
        summary['__affectedResources'] = {'us-east-1': ['r1']}
        html = PageBuilder('demo', rep).generateSummaryCardContent(summary)
        links = _anchors(html)

        for text in ('AWS docs', 'CDN'):
            a = links[text]
            assert a.get('target') == '_blank'
            assert {'noopener', 'noreferrer', 'nofollow'} <= set(a.get('rel'))

        local = links['Local']
        assert local.get('href') == 'other.html#z'
        assert local.get('target') is None and local.get('rel') is None

        # Excel export parses the same strings; it must still get the URLs.
        xl = ExcelBuilder._formatHyperlink(None, summary['__links'])
        assert xl.splitlines() == ['AWS docs, https://docs.aws.amazon.com/x.html',
                                   'CDN, //cdn.example.com/y', 'Local, other.html#z']
