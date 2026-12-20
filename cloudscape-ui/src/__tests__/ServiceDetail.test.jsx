import { describe, it, expect, afterEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';
import { MemoryRouter, Routes, Route } from 'react-router';

import ServiceDetail from '../components/ServiceDetail';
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

// One finding with every impact flag set.
const withImpacts = {
  ...REPORT,
  ec2: {
    ...REPORT.ec2,
    summary: {
      ...REPORT.ec2.summary,
      everyImpact: {
        ...REPORT.ec2.summary.openSecurityGroup,
        criticality: 'I',
        downtime: 1,
        slowness: 1,
        additionalCost: 1,
        needFullTest: 1,
        remediation: 'aws ec2 do-thing --id {ResourceId}'
      }
    }
  }
};

afterEach(() => {
  delete window.__REPORT_DATA__;
});

describe('ServiceDetail', () => {
  it('shows the severity as a word on every finding', async () => {
    const { container } = draw(REPORT, 'ec2');
    await screen.findByText('openSecurityGroup');

    const text = container.textContent;
    ['High', 'Medium', 'Low'].forEach(word => expect(text).toContain(word));
    // The word sits in the card header next to the check name.
    const header = screen.getByText('openSecurityGroup').parentElement;
    expect(header.textContent).toContain('High');
  });

  it('labels impact indicators with words and no emoji', async () => {
    const { container } = draw(withImpacts, 'ec2');
    await screen.findByText('everyImpact');

    const header = screen.getByText('everyImpact').parentElement;
    ['Informational', 'CLI fix', 'Downtime', 'Extra cost', 'Test', 'Performance']
      .forEach(word => expect(header.textContent).toContain(word));
    expect(header.textContent).not.toMatch(EMOJI);
    // The legend too.
    expect(container.textContent).toContain('Quick win');
    expect(container.textContent).not.toMatch(EMOJI);
  });

  it('counts failed checks from the summary keys, not a missing stats field', async () => {
    draw(REPORT, 'ec2');
    await screen.findByText('openSecurityGroup');

    // The stat's note sits under its value; the fixture has 3 ec2 checks.
    const stat = screen.getByText('from 120 rules run').parentElement;
    expect(stat.textContent).toBe('Failed checks3from 120 rules run');
    expect(screen.queryByText('Unique Rules')).toBeNull();
  });

  it('shows five stats with short labels', async () => {
    draw(REPORT, 'ec2');
    await screen.findByText('openSecurityGroup');

    ['Resources', 'Failed checks', 'High', 'Quick wins', 'CLI fix'].forEach(label =>
      expect(screen.getAllByText(label).length).toBeGreaterThan(0));
    ['Rules Executed', 'Suppressed', 'Time Spent'].forEach(label =>
      expect(screen.queryByText(label)).toBeNull());
  });

  it('says why a service is missing and how to include it', async () => {
    draw(REPORT, 'rds');

    expect(await screen.findByText('RDS is not in this report')).toBeTruthy();
    expect(screen.getByText(/--services rds/)).toBeTruthy();
  });

  it('says no resources were found when a service has none', async () => {
    draw({ ...REPORT, efs: { stats: { resources: 0, rules: 0 }, summary: {} } }, 'efs');

    expect(await screen.findByText('No EFS resources found')).toBeTruthy();
    expect(screen.getByText(/--regions/)).toBeTruthy();
  });

  it('says all checks passed when a service has resources and no failed checks', async () => {
    draw({ ...REPORT, efs: { stats: { resources: 3, rules: 9 }, summary: {} } }, 'efs');

    expect(await screen.findByText('No failed checks')).toBeTruthy();
    expect(screen.getByText(/All 9 checks passed on 3 EFS resources/)).toBeTruthy();
  });

  it('offers to clear filters when nothing matches', async () => {
    const { container } = draw(REPORT, 'ec2');
    await screen.findByText('openSecurityGroup');

    const input = container.querySelector('input[type="search"]');
    fireEvent.change(input, { target: { value: 'nothing-matches-this' } });
    expect(await screen.findByText('No matching failed checks')).toBeTruthy();

    fireEvent.click(screen.getByText('Clear filters'));
    expect(await screen.findByText('openSecurityGroup')).toBeTruthy();
  });
});
