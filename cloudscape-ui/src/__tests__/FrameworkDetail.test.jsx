import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, fireEvent, within, act } from '@testing-library/react';
import { MemoryRouter, Routes, Route, Link } from 'react-router';

import FrameworkDetail from '../components/FrameworkDetail';

// Description HTML as frameworks/Framework.py formatCheckAndLinks builds it:
// resource names are HTML-escaped by the server.
const describe_ = (names) =>
  "<dl><dt class='text-danger'><i class='fas fa-times'></i> [X.1] - Check one</dt>" +
  `<ul><li><b>[us-east-1]</b>${names}</li></ul></dd>` +
  "<dt class='text-success'><i class='fas fa-check'></i> [X.2]</i></dt></dl>";

const link = (url, text) => `<a target='_blank' rel='noopener noreferrer nofollow' href='${url}'>${text}</a>`;

const report = (description, refs = '') => ({
  framework_TEST: {
    metadata: { fullname: 'Test framework', description: 'Test' },
    summary: { mcn: [0, 1, 1] },
    details: [['Category.', '1', -1, description, refs]]
  }
});

const refsOf = (n) => Array.from({ length: n }, (_, i) => ({ title: `Doc ${i}`, url: `https://docs.aws.amazon.com/p${i}.html` }));

// Report with the structured `controls` list (frameworks/Framework.py buildControl).
const structured = (overrides = {}) => ({
  ec2: {
    summary: {
      EBSEncrypted: { shortDesc: 'Encrypt EBS volumes', __affectedResources: { 'us-east-1': ['vol-1', 'vol-2'] } }
    }
  },
  framework_TeST: {
    metadata: { fullname: 'Test framework', description: 'Test' },
    summary: { mcn: [1, 1, 1], stats: { 'EC2.': [1, 1, 1] } },
    details: [['EC2.', '2', -1, '<dl>legacy</dl>', ''], ['EC2.', '10', 1, '', ''], ['EC2.', '3', 0, 'Manual', '']],
    controls: [
      {
        id: 'EC2.2', title: 'Encrypt volumes', category: 'EC2.', section: '2', status: -1,
        checks: [
          { service: 'ec2', check: 'EBSEncrypted', status: 'fail' },
          { service: 'ec2', check: 'EBSSnapshotEncrypted', status: 'pass' },
          { service: 'rds', check: 'RDSEncrypted', status: 'notRun' }
        ],
        references: [
          { title: 'AWS Docs', url: 'https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html' },
          { title: 'AWS Docs', url: 'https://docs.aws.amazon.com/ebs/latest/userguide/ebs-encryption.html/' },
          { title: 'Bad', url: 'javascript:alert(1)' }
        ]
      },
      { id: 'EC2.10', title: '', category: 'EC2.', section: '10', status: 1, checks: [], references: [] },
      { id: 'EC2.3', title: '', category: 'EC2.', section: '3', status: 0, checks: [], references: refsOf(5) }
    ],
    ...overrides
  }
});

const draw = (data) => render(
  <MemoryRouter initialEntries={['/framework/test']}>
    <Routes>
      <Route path="/framework/:frameworkName" element={<FrameworkDetail data={data} />} />
    </Routes>
  </MemoryRouter>
);

const rowTexts = (container) => [...container.querySelectorAll('tbody tr')].map(tr => tr.querySelector('td').textContent);

describe('FrameworkDetail resource lists (old reports, no controls)', () => {
  it('shows resource names with the region in bold', () => {
    const { container } = draw(report(describe_('i-0abc, web&amp;db')));
    const bold = [...container.querySelectorAll('b')].map((b) => b.textContent);
    expect(bold).toContain('[us-east-1]');
    expect(container.textContent).toContain('i-0abc, web&db');
    expect(container.textContent).toContain('X.1');
    expect(container.textContent).toContain('Check one');
  });

  it('renders markup in resource names as text', () => {
    const names = '&lt;img src=x data-t=a&gt;, &amp;lt;img src=x data-t=b&amp;gt;';
    const { container } = draw(report(describe_(names)));
    expect(container.querySelector('img[data-t]')).toBeNull();
    expect(container.textContent).toContain('<img src=x data-t=a>');
    expect(container.textContent).toContain('&lt;img src=x data-t=b&gt;');
  });

  it('shows the root user name without the old <b> tags (services/iam/Iam.py)', () => {
    const { container } = draw(report(describe_('User::&lt;b&gt;root_id&lt;/b&gt;')));
    expect(container.textContent).toContain('User::root_id');
    expect(container.textContent).not.toContain('<b>');
  });

  it('joins category and rule id into one control id', () => {
    const { container } = draw(report(describe_('i-1')));
    expect(rowTexts(container)).toEqual(['Category.1']);
  });

  it('turns the reference HTML into deduped web links', () => {
    const refs = [link('https://docs.aws.amazon.com/a.html', 'Doc A'), link('https://docs.aws.amazon.com/a.html', 'Doc A'),
      link('javascript:alert(1)', 'Bad')].join('<br>');
    const { container } = draw(report(describe_('i-1'), refs));
    const hrefs = [...container.querySelectorAll('td a[href^="http"]')].map(a => a.getAttribute('href'));
    expect(hrefs).toEqual(['https://docs.aws.amazon.com/a.html']);
    expect(container.querySelector('a[href^="javascript"]')).toBeNull();
    expect(container.textContent).toContain('docs.aws.amazon.com');
  });
});

describe('FrameworkDetail with structured controls', () => {
  it('puts the table before the charts, and the charts start collapsed', () => {
    const { container, getByText } = draw(structured());
    const table = container.querySelector('table');
    const charts = getByText('Summary and charts');
    expect(table.compareDocumentPosition(charts) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(container.querySelector('[aria-expanded="false"]')).not.toBeNull();
  });

  it('shows "id - title" and the id alone when there is no title, in natural order', () => {
    const { container } = draw(structured());
    expect(rowTexts(container)).toEqual(['EC2.2 - Encrypt volumes', 'EC2.3', 'EC2.10']);
  });

  it('links failed checks to the findings page and shows other statuses as words', () => {
    const { container } = draw(structured());
    const row = container.querySelector('tbody tr');
    const a = [...row.querySelectorAll('a')].find(x => x.textContent.includes('EBSEncrypted'));
    expect(a.getAttribute('href')).toBe('#/page/findings?service=ec2&check=EBSEncrypted');
    expect(row.textContent).toContain('Encrypt EBS volumes (2 resources)');
    expect(row.textContent).toContain('RDSEncrypted (Not run)');
    // Passed and not-run checks have no findings rows, so no link.
    expect([...row.querySelectorAll('a')].some(x => x.textContent.includes('EBSSnapshotEncrypted'))).toBe(false);
  });

  it('shows failed checks first and folds more than 3 other checks', () => {
    const many = structured();
    many.framework_TeST.controls[0].checks = [
      { service: 'ec2', check: 'P1', status: 'pass' }, { service: 'ec2', check: 'P2', status: 'pass' },
      { service: 'ec2', check: 'N1', status: 'notRun' }, { service: 'ec2', check: 'EBSEncrypted', status: 'fail' },
      { service: 'ec2', check: 'P3', status: 'pass' }, { service: 'ec2', check: 'N2', status: 'notRun' }
    ];
    const { container } = draw(many);
    const row = container.querySelector('tbody tr');
    expect(row.textContent.indexOf('EBSEncrypted')).toBeLessThan(row.textContent.indexOf('P1'));
    // passed before not run; the 2 not-run checks are folded
    expect(row.textContent).toContain('P3');
    expect(row.textContent).not.toContain('N1');
    fireEvent.click(within(row).getByText('Show 2 other checks (2 not run)'));
    expect(row.textContent).toContain('N1');
    expect(row.textContent).toContain('N2');
  });

  it('shows each reference once, as an external link with its host and page', () => {
    const { container } = draw(structured());
    const row = container.querySelector('tbody tr');
    const refs = [...row.querySelectorAll('a[href^="https://"]')];
    expect(refs).toHaveLength(1);
    expect(refs[0].getAttribute('target')).toBe('_blank');
    expect(row.textContent).toContain('docs.aws.amazon.com › ebs-encryption');
    expect(row.querySelector('a[href^="javascript"]')).toBeNull();
  });

  it('shows three references, then "Show 2 more"', () => {
    const { container, getByText } = draw(structured());
    const row = [...container.querySelectorAll('tbody tr')][1];
    expect(row.querySelectorAll('a[href^="https://"]')).toHaveLength(3);
    fireEvent.click(within(row).getByText('Show 2 more'));
    expect(row.querySelectorAll('a[href^="https://"]')).toHaveLength(5);
    expect(getByText('Show fewer')).toBeTruthy();
  });

  it('names status 0 "Not assessed" in the cell and the tab', () => {
    const { container } = draw(structured());
    expect(container.textContent).toContain('Not assessed (1)');
    expect(container.textContent).not.toMatch(/Not Available/i);
  });

  it('filters by the status tabs', () => {
    const { container, getByText } = draw(structured());
    fireEvent.click(getByText('Compliant (1)'));
    expect(rowTexts(container)).toEqual(['EC2.10']);
  });

  it('uses the framework code in its own case in the title', () => {
    const { container } = draw(structured());
    expect(container.querySelector('h1').textContent).toBe('Test framework (TeST)');
  });
});

describe('FrameworkDetail column widths', () => {
  const checksHeader = (container) => [...container.querySelectorAll('thead th')]
    .find(th => th.textContent.includes('Mapped checks'));

  afterEach(() => {
    vi.useRealTimers();
    window.innerWidth = 1024;
  });

  it('gives Mapped checks half the room above 1280 px, again after a window resize', () => {
    vi.useFakeTimers();
    window.innerWidth = 1280;
    const { container } = draw(structured());
    expect(checksHeader(container).style.width).toBe('290px');

    window.innerWidth = 1440;
    act(() => {
      window.dispatchEvent(new Event('resize'));
      vi.advanceTimersByTime(200);
    });
    expect(checksHeader(container).style.width).toBe('370px');
  });
});

describe('FrameworkDetail between frameworks', () => {
  it('starts the next framework on the All tab', () => {
    const data = { ...structured(), framework_OTHER: { ...structured().framework_TeST } };
    const { container, getByText } = render(
      <MemoryRouter initialEntries={['/framework/test']}>
        <Routes>
          <Route path="/framework/:frameworkName" element={<FrameworkDetail data={data} />} />
        </Routes>
        <Link to="/framework/other">other</Link>
      </MemoryRouter>
    );
    fireEvent.click(getByText('Compliant (1)'));
    expect(rowTexts(container)).toEqual(['EC2.10']);
    fireEvent.click(getByText('other'));
    expect(container.querySelector('h1').textContent).toBe('Test framework (OTHER)');
    expect(rowTexts(container)).toEqual(['EC2.2 - Encrypt volumes', 'EC2.3', 'EC2.10']);
  });
});

describe('FrameworkDetail not found', () => {
  it('renders a message and keeps the hook order', () => {
    const { container, rerender } = draw({});
    expect(container.textContent).toContain('was not found');
    // Same component instance gets data: hooks above the early return must not change count.
    rerender(
      <MemoryRouter initialEntries={['/framework/test']}>
        <Routes>
          <Route path="/framework/:frameworkName" element={<FrameworkDetail data={structured()} />} />
        </Routes>
      </MemoryRouter>
    );
    expect(container.querySelector('table')).not.toBeNull();
  });
});

describe('FrameworkDetail KPI panel (framework_PBMY.kpi)', () => {
  const kpi = [
    { id: 'openHighFindings', label: 'Open high severity findings', value: 7, status: 'evaluated', note: '' },
    { id: 'openExposureFindings', label: 'Open critical exposure findings', value: null, status: 'notEvaluated', note: 'Not counted here yet: see the Security Hub check shubOpenCriticalExposures.' }
  ];

  it('shows a number for an evaluated KPI and "Not evaluated" for a placeholder', () => {
    const { getByTestId } = draw(structured({ kpi }));
    expect(getByTestId('kpi-openHighFindings').textContent).toContain('7');
    const ph = getByTestId('kpi-openExposureFindings').textContent;
    expect(ph).toContain('Not evaluated');
    expect(ph).toContain('shubOpenCriticalExposures');
  });

  it('shows no panel when the framework has no kpi', () => {
    const { queryByText } = draw(structured());
    expect(queryByText('Key metrics')).toBeNull();
  });
});
