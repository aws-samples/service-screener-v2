import { describe, it, expect, beforeAll } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter, Routes, Route } from 'react-router';

import ModernizePage, { trackToSankey, pathwayLink } from '../components/ModernizePage';
import CustomPage from '../components/CustomPage';

beforeAll(() => {
  // Recharts' ResponsiveContainer needs ResizeObserver, which jsdom lacks.
  if (!globalThis.ResizeObserver) {
    globalThis.ResizeObserver = class { observe() {} unobserve() {} disconnect() {} };
  }
});

// Shaped like customPage_modernize from Modernize.buildPathways.
const pathway = (id, name, service, check, count, target, why = 'because') => ({
  id, name, service, check, count, target, why
});

const DATA = {
  customPage_modernize: {
    total: 6,
    tracks: [
      {
        id: 'graviton', name: 'Graviton (Arm)', description: 'Move to Arm.', count: 4,
        pathways: [
          pathway('ec2-graviton', 'EC2 to Graviton', 'EC2', 'EC2Graviton', 3, 'Graviton instance family'),
          pathway('lambda-arm', 'Lambda to arm64', 'LAMBDA', 'UseArmArchitecture', 1, 'Lambda arm64 architecture')
        ]
      },
      {
        id: 'database', name: 'Database moves', description: 'Move DBs.', count: 2,
        pathways: [
          pathway('rds-to-aurora', 'RDS to Aurora', 'RDS', 'ConsiderAurora', 1, 'Amazon Aurora'),
          pathway('rds-open', 'Commercial to open source', 'RDS', 'ConsiderOpenSource', 1, 'Amazon Aurora')
        ]
      }
    ]
  }
};

describe('trackToSankey', () => {
  it('links track -> pathway -> target and shares a target node', () => {
    const { nodes, links } = trackToSankey(DATA.customPage_modernize.tracks[1]);
    expect(nodes.map(n => n.name)).toEqual([
      'Database moves (2)', 'RDS to Aurora (1)', 'Amazon Aurora', 'Commercial to open source (1)'
    ]);
    expect(links).toEqual([
      { source: 0, target: 1, value: 1 },
      { source: 1, target: 2, value: 1 },
      { source: 0, target: 3, value: 1 },
      { source: 3, target: 2, value: 1 }
    ]);
    expect(nodes[1].href).toBe('#/page/findings?service=RDS&check=ConsiderAurora');
    expect(nodes[0].href).toBeUndefined();
  });
});

describe('pathwayLink', () => {
  it('uses the Findings by Check URL format', () => {
    expect(pathwayLink({ service: 'EC2', check: 'EC2Graviton' }))
      .toBe('#/page/findings?service=EC2&check=EC2Graviton');
  });
});

describe('ModernizePage', () => {
  it('renders one section per track with a pathway table', () => {
    render(<ModernizePage data={DATA} />);
    expect(screen.getByText('Graviton (Arm)')).toBeTruthy();
    expect(screen.getByText('Database moves')).toBeTruthy();

    const table = screen.getByRole('table', { name: 'Graviton (Arm) pathways' });
    const rows = within(table).getAllByRole('row');
    expect(rows).toHaveLength(3); // header + 2 pathways
    expect(within(rows[1]).getByText('EC2')).toBeTruthy();
    expect(within(rows[1]).getByText('3')).toBeTruthy();
    expect(within(rows[1]).getByText('Graviton instance family')).toBeTruthy();
    expect(within(rows[1]).getByText('because')).toBeTruthy();
  });

  it('links each pathway to its findings in a new tab', () => {
    render(<ModernizePage data={DATA} />);
    const link = screen.getByRole('link', { name: /EC2Graviton findings/ });
    expect(link.getAttribute('href')).toBe('#/page/findings?service=EC2&check=EC2Graviton');
    expect(link.getAttribute('target')).toBe('_blank');
    const lambda = screen.getByRole('link', { name: /UseArmArchitecture findings/ });
    expect(lambda.getAttribute('href')).toBe('#/page/findings?service=LAMBDA&check=UseArmArchitecture');
  });

  it('has no beta wording', () => {
    const { container } = render(<ModernizePage data={DATA} />);
    expect(container.textContent).not.toMatch(/beta/i);
  });

  it('shows an empty state when no pathway qualifies', () => {
    render(<ModernizePage data={{ customPage_modernize: { tracks: [], total: 0 } }} />);
    expect(screen.getByText('No modernization pathways')).toBeTruthy();
    expect(screen.queryByRole('table')).toBeNull();
  });

  it('shows the empty state when the data is missing or old-shaped', () => {
    render(<ModernizePage data={{ customPage_modernize: { Computes: { nodes: [], links: [] } } }} />);
    expect(screen.getByText('No modernization pathways')).toBeTruthy();
  });

  it('says why when custom pages were disabled', () => {
    render(<ModernizePage data={{ customPage_modernize: { error: 'CustomPage processing disabled', tracks: [], total: 0 } }} />);
    expect(screen.getByText(/not available: CustomPage processing disabled/)).toBeTruthy();
  });

  it('is what #/page/modernize renders', () => {
    render(
      <MemoryRouter initialEntries={['/page/modernize']}>
        <Routes>
          <Route path="/page/:pageName" element={<CustomPage data={DATA} />} />
        </Routes>
      </MemoryRouter>
    );
    expect(screen.getByText('Modernization Recommendations')).toBeTruthy();
    expect(screen.getByRole('table', { name: 'Database moves pathways' })).toBeTruthy();
  });
});
