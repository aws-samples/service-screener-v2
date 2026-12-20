import { describe, it, expect, afterEach, vi } from 'vitest';
import { render, screen, act } from '@testing-library/react';
import { MemoryRouter, Routes, Route } from 'react-router';
import createWrapper from '@cloudscape-design/components/test-utils/dom';

import ServiceDetail from '../components/ServiceDetail';
import { toRows, loadPreferences } from '../components/ServiceFindingsTable';
import { parseLinks } from '../components/FindingDetail';
import { getServiceFindings } from '../utils/dataLoader';
import { REPORT } from './fixtures/report';

const EMOJI = /[\u{1F300}-\u{1FAFF}\u{2300}-\u{23FF}\u{2600}-\u{27BF}]/u;

const draw = (data, service) => {
  window.__REPORT_DATA__ = data;
  return render(
    <MemoryRouter initialEntries={[`/service/${service}`]}>
      <Routes>
        <Route path="/service/:serviceName" element={<ServiceDetail />} />
      </Routes>
    </MemoryRouter>
  );
};

// One finding with every impact flag set, links and a CLI fix.
const withImpacts = {
  ...REPORT,
  ec2: {
    ...REPORT.ec2,
    summary: {
      ...REPORT.ec2.summary,
      everyImpact: {
        ...REPORT.ec2.summary.openSecurityGroup,
        criticality: 'I',
        shortDesc: 'Every <b>impact</b> flag',
        downtime: 1,
        slowness: 1,
        additionalCost: 1,
        needFullTest: 1,
        remediation: 'aws ec2 do-thing --id {ResourceId}',
        __links: ["<a href='https://docs.aws.amazon.com/ec2/'>EC2 guide</a>", "<a href='javascript:alert(1)'>bad</a>"],
        __affectedResources: { 'us-east-1': ['i-1', 'i-2'], 'ap-southeast-1': ['i-3'] }
      }
    }
  }
};

const table = (container) => createWrapper(container).findTable('[aria-label="Failed checks"]')
  || createWrapper(container).findTable();
const checkNames = (container) => {
  const t = createWrapper(container).findTable();
  return t.findRows().map(row => row.findAll('a')[0]?.getElement().textContent);
};

afterEach(() => {
  delete window.__REPORT_DATA__;
  vi.restoreAllMocks();
});

describe('ServiceDetail findings table', () => {
  it('lists one row per failed check, High first', async () => {
    const { container } = draw(REPORT, 'ec2');
    await screen.findByText('openSecurityGroup');

    expect(checkNames(container)).toEqual(['openSecurityGroup', 'unencryptedVolume', 'oldAmi']);
    const headers = table(container).findColumnHeaders().map(h => h.getElement().textContent);
    ['Severity', 'Check', 'Title', 'Pillar', 'Affected resources', 'Quick win', 'CLI fix']
      .forEach(label => expect(headers.join('|')).toContain(label));
  });

  it('shows severity as a word and the affected resource count per check', async () => {
    const { container } = draw(REPORT, 'ec2');
    await screen.findByText('openSecurityGroup');

    const first = createWrapper(container).findTable().findRows()[0].getElement().textContent;
    expect(first).toContain('High');
    expect(first).toContain('Restrict open security groups');
    expect(first).toContain('22');
  });

  it('sorts by a column when its header is clicked', async () => {
    const { container } = draw(REPORT, 'ec2');
    await screen.findByText('openSecurityGroup');

    const t = createWrapper(container).findTable();
    // Column 1 is the selection radio; 3 is Check.
    act(() => t.findColumnSortingArea(3).click());
    expect(checkNames(container)).toEqual(['oldAmi', 'openSecurityGroup', 'unencryptedVolume']);
  });

  it('filters with the property filter and offers to clear a filter that matches nothing', async () => {
    const { container } = draw(REPORT, 'ec2');
    await screen.findByText('openSecurityGroup');

    const filter = createWrapper(container).findPropertyFilter();
    act(() => filter.setInputValue('volume'));
    act(() => filter.findNativeInput().keydown(13));
    expect(checkNames(container)).toEqual(['unencryptedVolume']);

    act(() => filter.findRemoveAllButton().click());
    act(() => filter.setInputValue('nothing-matches-this'));
    act(() => filter.findNativeInput().keydown(13));
    expect(await screen.findByText('No matching failed checks')).toBeTruthy();

    act(() => screen.getByText('Clear filters').click());
    expect(checkNames(container)).toHaveLength(3);
  });

  it('opens the split panel with description, resources per region, fix and links', async () => {
    const { container } = draw(withImpacts, 'ec2');
    await screen.findByText('everyImpact');

    act(() => screen.getByText('everyImpact').click());
    const panel = createWrapper(container).findSplitPanel();
    expect(panel).toBeTruthy();
    const text = panel.getElement().textContent;

    expect(panel.findHeader().getElement().textContent).toBe('everyImpact');
    expect(text).toContain('Informational');
    ['Downtime', 'Extra cost', 'Test', 'Performance', 'CLI fix'].forEach(word => expect(text).toContain(word));
    expect(text).not.toMatch(EMOJI);
    expect(text).toContain('ap-southeast-1 (1)');
    expect(text).toContain('us-east-1 (2)');
    expect(text).toContain('aws ec2 do-thing');
    expect(text).toContain('EC2 guide');
    expect(text).not.toContain('bad');
  });

  it('exports the filtered checks as CSV', async () => {
    const created = [];
    URL.createObjectURL = vi.fn(blob => { created.push(blob); return 'blob:x'; });
    URL.revokeObjectURL = vi.fn();
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    draw(withImpacts, 'ec2');
    await screen.findByText('everyImpact');
    act(() => screen.getByText('Export CSV').click());

    expect(created).toHaveLength(1);
    const csv = await created[0].text();
    const lines = csv.split('\r\n');
    expect(lines[0]).toBe('"Severity","Check","Title","Pillar","Affected resources","Regions","Quick win","CLI fix","CLI command","Resource IDs"');
    expect(lines).toHaveLength(5);
    expect(csv).toContain('"Every impact flag"');
    expect(csv).toContain('"ap-southeast-1:i-3; us-east-1:i-1; us-east-1:i-2"');
  });
});

describe('ServiceDetail page', () => {
  it('counts failed checks from the summary keys, not a missing stats field', async () => {
    draw(REPORT, 'ec2');
    await screen.findByText('openSecurityGroup');

    const stat = screen.getByText('from 120 rules run').parentElement;
    expect(stat.textContent).toBe('Failed checks3from 120 rules run');
  });

  it('keeps the charts collapsed below the table', async () => {
    const { container } = draw(REPORT, 'ec2');
    await screen.findByText('openSecurityGroup');

    const charts = createWrapper(container).findAllExpandableSections()
      .find(section => section.findHeaderText().getElement().textContent === 'Charts');
    const tableEl = createWrapper(container).findTable().getElement();
    // eslint-disable-next-line no-bitwise
    expect(tableEl.compareDocumentPosition(charts.getElement()) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(charts.findExpandedContent()).toBeNull();
  });

  it('has no hashed Cloudscape class override or hard-coded hex colours', async () => {
    const { container } = draw(withImpacts, 'ec2');
    await screen.findByText('everyImpact');

    act(() => screen.getByText('everyImpact').click());
    expect(container.querySelectorAll('style')).toHaveLength(0);
    // Inline colours are design tokens (CSS variables), never fixed values.
    const inline = [...container.querySelectorAll('[style]')].map(el => el.getAttribute('style'));
    // A token reads var(--name, #fallback); only colours outside var() count.
    inline.map(style => style.replace(/var\([^)]*\)/g, 'var()'))
      .forEach(style => expect(style).not.toMatch(/#[0-9a-f]{3,6}\b|rgba?\(/i));
  });

  it('says why a service is missing and how to include it', async () => {
    draw(REPORT, 'rds');

    expect(await screen.findByText('RDS is not in this report')).toBeTruthy();
    expect(screen.getByText(/--services rds/)).toBeTruthy();
  });

  it('says no resources were found when a service has none', async () => {
    draw({ ...REPORT, efs: { stats: { resources: 0, rules: 0 }, summary: {} } }, 'efs');

    expect(await screen.findByText('No EFS resources found')).toBeTruthy();
  });

  it('says all checks passed when a service has resources and no failed checks', async () => {
    draw({ ...REPORT, efs: { stats: { resources: 3, rules: 9 }, summary: {} } }, 'efs');

    expect(await screen.findByText(/All 9 checks passed on 3 EFS resources/)).toBeTruthy();
  });
});

describe('table rows and links', () => {
  it('turns HTML titles into text and flags quick wins and CLI fixes', () => {
    const rows = toRows(getServiceFindings(withImpacts.ec2));
    const row = rows.find(r => r.ruleName === 'everyImpact');

    expect(row.title).toBe('Every impact flag');
    expect(row.quickWin).toBe('No');
    expect(row.cliFix).toBe('Yes');
    expect(row.resourcesCount).toBe(3);
    expect(row.regions).toBe('ap-southeast-1, us-east-1');
  });

  it('keeps only http(s) documentation links, from a list or a JSON string', () => {
    const html = ["<a href='https://docs.aws.amazon.com/x'>X</a>", "<a href='javascript:void(0)'>Y</a>"];

    expect(parseLinks(html)).toEqual([{ href: 'https://docs.aws.amazon.com/x', title: '(docs.aws.amazon.com) X' }]);
    expect(parseLinks(JSON.stringify(html))).toHaveLength(1);
    expect(parseLinks(undefined)).toEqual([]);
  });
});

describe('table preferences', () => {
  afterEach(() => window.localStorage.clear());

  it('keeps a saved page size and columns, and drops bad values', () => {
    expect(loadPreferences().pageSize).toBe(20);

    const display = loadPreferences().contentDisplay.map(c => (c.id === 'title' ? { ...c, visible: false } : c));
    window.localStorage.setItem('ssv2-service-table-preferences', JSON.stringify({ pageSize: 10, contentDisplay: display }));
    expect(loadPreferences().pageSize).toBe(10);
    expect(loadPreferences().contentDisplay.find(c => c.id === 'title').visible).toBe(false);

    window.localStorage.setItem('ssv2-service-table-preferences', JSON.stringify({ pageSize: 7, contentDisplay: [{ id: 'x' }] }));
    expect(loadPreferences().pageSize).toBe(20);
    expect(loadPreferences().contentDisplay.find(c => c.id === 'title').visible).toBe(true);

    window.localStorage.setItem('ssv2-service-table-preferences', '{not json');
    expect(loadPreferences().pageSize).toBe(20);
  });
});
