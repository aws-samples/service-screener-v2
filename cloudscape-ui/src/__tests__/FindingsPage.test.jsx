import { describe, it, expect, vi } from 'vitest';
import { render } from '@testing-library/react';
import { MemoryRouter } from 'react-router';

import FindingsPage from '../components/FindingsPage';
import FindingsByCheckPage from '../components/FindingsByCheckPage';
import { getSeverity } from '../utils/severity';

// Badge renders its colour as data, so the test reads the colour each page asked for.
vi.mock('@cloudscape-design/components/badge', () => ({
  default: ({ color, children }) => <span data-testid="badge" data-color={color}>{children}</span>
}));

const row = (Check, Severity, ResourceID) => ({
  service: 'EC2', Region: 'us-east-1', Check, Type: 'Security', ResourceID, Severity, Status: 'New'
});

const DATA = {
  ec2: { summary: {} },
  customPage_findings: {
    findings: [
      row('LowCheck', 'Low', 'r1'),
      row('HighCheck', 'High', 'r2'),
      row('InfoCheck', 'Informational', 'r3'),
      row('MediumCheck', 'Medium', 'r4')
    ],
    suppressed: []
  }
};

const draw = (Page) => render(
  <MemoryRouter initialEntries={['/page/findings']}><Page data={DATA} /></MemoryRouter>
);

const severityBadges = (container) => Object.fromEntries(
  [...container.querySelectorAll('[data-testid="badge"]')]
    .filter(b => getSeverity(b.textContent).code)
    .map(b => [b.textContent, b.getAttribute('data-color')])
);

describe('FindingsPage severity', () => {
  it('uses the shared severity colours, the same as Findings by Check', () => {
    const cross = severityBadges(draw(FindingsPage).container);
    const byCheck = severityBadges(draw(FindingsByCheckPage).container);

    for (const word of ['High', 'Medium', 'Low', 'Informational']) {
      expect(cross[word]).toBe(getSeverity(word).badge);
    }
    expect(cross).toEqual(byCheck);
  });

  it('sorts by severity worst first by default', () => {
    const { container } = draw(FindingsPage);
    const shown = [...container.querySelectorAll('tbody tr')].map(tr => tr.querySelectorAll('td')[2].textContent);

    expect(shown).toEqual(['HighCheck', 'MediumCheck', 'LowCheck', 'InfoCheck']);
  });
});

describe('FindingsPage resource names', () => {
  it('shows the root user without the <b> tags the scan adds for the old report', () => {
    const data = { ...DATA, customPage_findings: { findings: [row('rootMfaActive', 'High', 'User::<b>root_id</b>')], suppressed: [] } };
    const { container } = render(<MemoryRouter initialEntries={['/page/findings']}><FindingsPage data={data} /></MemoryRouter>);
    expect(container.querySelector('tbody').textContent).toContain('User::root_id');
    expect(container.querySelector('tbody').textContent).not.toContain('<b>');
  });

  it('uses pillar tag colours that keep white text readable', () => {
    const data = { ...DATA, customPage_findings: { findings: [{ ...row('OpsCheck', 'Low', 'r9'), Type: 'Operational Excellence' }], suppressed: [] } };
    const { container } = render(<MemoryRouter initialEntries={['/page/findings']}><FindingsPage data={data} /></MemoryRouter>);
    const tag = [...container.querySelectorAll('tbody span')].find(s => s.textContent === 'Operational Excellence');
    expect(tag.style.backgroundColor).toBe('rgb(179, 80, 10)');
  });
});
