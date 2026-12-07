"""ContentProcessor.process_external_link: which links count as external, and rel merge."""

import pytest

from utils.ContentEnrichment.content_processor import ContentProcessor

REL3 = {'noopener', 'noreferrer', 'nofollow'}


@pytest.fixture
def processor():
    return ContentProcessor()


@pytest.mark.parametrize('url', [
    'https://aws.amazon.com/x',
    'HTTP://EXAMPLE.COM',
    '//evil.com/x',          # protocol-relative: same scheme, other host
    '/\\evil.com/x',         # browsers read '\' as '/'
    ' //evil.com/x',
])
def test_external_links_get_blank_and_rel(processor, url):
    link = processor.process_external_link(url, 't', '_self')
    assert link['target'] == '_blank'
    assert set(link['rel'].split()) == REL3
    assert link['href'] == url


@pytest.mark.parametrize('url', ['/relative/path', '#anchor', 'mailto:a@b.com', ''])
def test_non_external_links_unchanged(processor, url):
    link = processor.process_external_link(url, 't', '_self', 'help')
    assert link['target'] == '_self'
    assert link['rel'] == 'help'


def test_rel_merge_keeps_existing_tokens_without_duplicates(processor):
    link = processor.process_external_link('//cdn.example.com/a', 't', '_self', 'nofollow external nofollow')
    assert link['rel'].split() == ['nofollow', 'external', 'noopener', 'noreferrer']
