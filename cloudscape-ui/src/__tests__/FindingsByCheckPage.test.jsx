import { describe, it, expect } from 'vitest';
import { render, within } from '@testing-library/react';
import { HashRouter, MemoryRouter } from 'react-router';

import FindingsByCheckPage, {
  groupFindingsByCheck,
  filterGroupedItems,
  findingsLinkFor
} from '../components/FindingsByCheckPage';
import FindingsPage from '../components/FindingsPage';
import ServiceScreenerSideNav from '../components/SideNavigation';

// Rows shaped like customPage_findings (one per flagged resource, from
// workItem.xlsx): service is the upper-case sheet name, Check the check id.
const row = (service, Check, Severity, ResourceID, Status = 'New') => ({
  service, Region: 'us-east-1', Check, Type: 'Security', ResourceID, Severity, Status
});

const DATA = {
  ec2: {
    summary: {
      EBSEncrypted: { shortDesc: 'Encrypt EBS volumes', criticality: 'H' },
      EBSEncryptedSnapshot: { shortDesc: 'Encrypt EBS snapshots', criticality: 'M' }
    }
  },
  s3: {
    summary: {
      BucketVersioning: { shortDesc: 'Enable bucket versioning', criticality: 'L' }
    }
  },
  customPage_findings: {
    findings: [
      row('EC2', 'EBSEncrypted', 'High', 'vol-1'),
      row('EC2', 'EBSEncrypted', 'High', 'vol-2'),
      row('EC2', 'EBSEncrypted', 'High', 'vol-3'),
      row('EC2', 'EBSEncryptedSnapshot', 'Medium', 'snap-1'),
      row('S3', 'BucketVersioning', 'Low', 'bucket-a'),
      row('S3', 'BucketVersioning', 'Low', 'bucket-b')
    ],
    suppressed: [
      row('EC2', 'EBSEncrypted', 'High', 'vol-9', 'Suppressed'),
      row('S3', 'MfaDelete', 'Medium', 'bucket-z', 'Suppressed')
    ]
  }
};

const byCheck = (items) => Object.fromEntries(items.map(i => [i.Check, i]));

describe('groupFindingsByCheck', () => {
  it('collapses one row per resource into one row per check with a count', () => {
    const groups = byCheck(groupFindingsByCheck(DATA));

    expect(Object.keys(groups).sort()).toEqual(['BucketVersioning', 'EBSEncrypted', 'EBSEncryptedSnapshot']);
    expect(groups.EBSEncrypted).toMatchObject({ service: 'EC2', Severity: 'High', count: 3, shortDesc: 'Encrypt EBS volumes' });
    expect(groups.EBSEncryptedSnapshot.count).toBe(1);
    expect(groups.BucketVersioning).toMatchObject({ service: 'S3', count: 2, shortDesc: 'Enable bucket versioning' });
  });

  it('counts only active findings, never suppressed ones', () => {
    const groups = byCheck(groupFindingsByCheck(DATA));

    expect(groups.EBSEncrypted.count).toBe(3);
    expect(groups.MfaDelete).toBeUndefined();
  });

  it('keeps the same check id apart across services', () => {
    const data = {
      customPage_findings: {
        findings: [row('EC2', 'SameId', 'Low', 'a'), row('RDS', 'SameId', 'Low', 'b')]
      }
    };
    expect(groupFindingsByCheck(data)).toHaveLength(2);
  });

  it('returns nothing when the findings page data is missing', () => {
    expect(groupFindingsByCheck({})).toEqual([]);
    expect(groupFindingsByCheck({ customPage_findings: { error: 'disabled', findings: [] } })).toEqual([]);
  });
});

describe('filterGroupedItems', () => {
  const items = groupFindingsByCheck(DATA);
  const checks = (query) => filterGroupedItems(items, query).map(i => i.Check).sort();

  it('filters by service, check and severity', () => {
    expect(checks({ tokens: [{ propertyKey: 'service', operator: '=', value: 's3' }], operation: 'and' }))
      .toEqual(['BucketVersioning']);
    expect(checks({ tokens: [{ propertyKey: 'Check', operator: ':', value: 'ebs' }], operation: 'and' }))
      .toEqual(['EBSEncrypted', 'EBSEncryptedSnapshot']);
    expect(checks({ tokens: [{ propertyKey: 'Severity', operator: '!=', value: 'High' }], operation: 'and' }))
      .toEqual(['BucketVersioning', 'EBSEncryptedSnapshot']);
  });

  it('combines tokens with and / or', () => {
    const tokens = [
      { propertyKey: 'service', operator: '=', value: 'EC2' },
      { propertyKey: 'Severity', operator: '=', value: 'Low' }
    ];
    expect(checks({ tokens, operation: 'and' })).toEqual([]);
    expect(checks({ tokens, operation: 'or' })).toEqual(['BucketVersioning', 'EBSEncrypted', 'EBSEncryptedSnapshot']);
  });
});

describe('findingsLinkFor', () => {
  it('points at the Findings route with service and check params', () => {
    expect(findingsLinkFor({ service: 'EC2', Check: 'EBSEncrypted' }))
      .toBe('#/page/findings?service=EC2&check=EBSEncrypted');
  });

  it('encodes unusual check ids', () => {
    expect(findingsLinkFor({ service: 'IAM', Check: 'a b&c' }))
      .toBe('#/page/findings?service=IAM&check=a+b%26c');
  });
});

describe('FindingsByCheckPage', () => {
  const draw = () => render(<HashRouter><FindingsByCheckPage data={DATA} /></HashRouter>);

  it('renders one row per check, sorted by count descending by default', () => {
    const { container } = draw();
    const rows = container.querySelectorAll('tbody tr');

    expect(rows).toHaveLength(3);
    expect(rows[0].textContent).toContain('EBSEncrypted');
    expect(rows[0].textContent).toContain('Encrypt EBS volumes');
    expect(rows[0].textContent).toContain('3');
    expect(rows[1].textContent).toContain('BucketVersioning');
    expect(rows[2].textContent).toContain('EBSEncryptedSnapshot');
  });

  it('shows a property filter and pagination', () => {
    const { container } = draw();

    expect(container.querySelector('input[aria-label="Filter checks"]')).not.toBeNull();
    expect(container.querySelector('[aria-label="Next page"]')).not.toBeNull();
  });

  it('links each check to the Findings page in a new tab', () => {
    const { container } = draw();
    const firstRow = container.querySelector('tbody tr');
    const link = within(firstRow).getByRole('link', { name: /Open findings for EBSEncrypted/ });

    expect(link.getAttribute('href')).toBe('#/page/findings?service=EC2&check=EBSEncrypted');
    expect(link.getAttribute('target')).toBe('_blank');
    expect(link.getAttribute('rel')).toContain('noopener');
  });

  it('shows the empty state when there are no active findings', () => {
    const data = { customPage_findings: { findings: [], suppressed: [row('EC2', 'X', 'High', 'r')] } };
    const { container, getByText } = render(<HashRouter><FindingsByCheckPage data={data} /></HashRouter>);

    expect(getByText('No checks')).toBeTruthy();
    expect(container.textContent).toContain('Checks flagged: 0');
    expect(container.textContent).toContain('Flagged resources: 0');
  });

  it('renders a check that has no short description', () => {
    const data = { customPage_findings: { findings: [row('KMS', 'NoSummaryCheck', 'Low', 'k1')] } };
    const { container } = render(<HashRouter><FindingsByCheckPage data={data} /></HashRouter>);
    const rows = container.querySelectorAll('tbody tr');

    expect(rows).toHaveLength(1);
    expect(rows[0].textContent).toContain('NoSummaryCheck');
    expect(groupFindingsByCheck(data)[0].shortDesc).toBe('');
  });
});

describe('FindingsPage ?check= deep link', () => {
  const drawAt = (url) => render(
    <MemoryRouter initialEntries={[url]}><FindingsPage data={DATA} /></MemoryRouter>
  );
  const shownChecks = (container) =>
    [...container.querySelectorAll('tbody tr')].map(tr => tr.querySelectorAll('td')[2].textContent);

  it('prefilters to exactly that check, not checks sharing its prefix', () => {
    const { container } = drawAt('/page/findings?service=EC2&check=EBSEncrypted');
    const checks = shownChecks(container);

    expect(checks).toHaveLength(3);
    expect(new Set(checks)).toEqual(new Set(['EBSEncrypted']));
  });

  it('still honours the existing service param on its own', () => {
    const { container } = drawAt('/page/findings?service=S3');

    expect(shownChecks(container)).toEqual(['BucketVersioning', 'BucketVersioning']);
  });

  it('round-trips a check id with special characters from the link', () => {
    const data = {
      customPage_findings: {
        findings: [row('IAM', 'a b&c/d?e#f', 'High', 'r1'), row('IAM', 'a b&c', 'High', 'r2')]
      }
    };
    const href = findingsLinkFor({ service: 'IAM', Check: 'a b&c/d?e#f' });
    const { container } = render(
      <MemoryRouter initialEntries={[href.slice(1)]}><FindingsPage data={data} /></MemoryRouter>
    );

    expect(shownChecks(container)).toEqual(['a b&c/d?e#f']);
  });

  it('still honours the existing type and severity params', () => {
    const data = {
      customPage_findings: {
        findings: [
          row('EC2', 'A', 'High', 'r1'),
          row('EC2', 'B', 'Low', 'r2'),
          { ...row('EC2', 'C', 'High', 'r3'), Type: 'Cost Optimization' }
        ]
      }
    };
    const { container } = render(
      <MemoryRouter initialEntries={['/page/findings?type=Security&severity=High']}>
        <FindingsPage data={data} />
      </MemoryRouter>
    );

    expect(shownChecks(container)).toEqual(['A']);
  });

  it('shows every active finding with no params', () => {
    const { container } = drawAt('/page/findings');

    expect(container.querySelectorAll('tbody tr')).toHaveLength(6);
  });
});

describe('SideNavigation', () => {
  it('lists Findings by Check right after the Findings page', () => {
    const { container } = render(<HashRouter><ServiceScreenerSideNav /></HashRouter>);
    const hrefs = [...container.querySelectorAll('a')].map(a => a.getAttribute('href'));
    const findingsAt = hrefs.indexOf('#/page/findings');

    expect(findingsAt).toBeGreaterThan(-1);
    expect(hrefs[findingsAt + 1]).toBe('#/findings-by-check');
  });
});
