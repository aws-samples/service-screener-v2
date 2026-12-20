import { describe, it, expect } from 'vitest';
import { render, fireEvent } from '@testing-library/react';
import { MemoryRouter } from 'react-router';

import FrameworkOverview from '../components/FrameworkOverview';
import { breadcrumbsFor } from '../App';

const data = {
  framework_CIS: { metadata: { shortname: 'CIS AWS', fullname: 'CIS Benchmark' }, summary: { mcn: [1, 9, 1] } },
  framework_RMiT: { metadata: { shortname: 'BNM RMiT', fullname: 'Risk Management in Technology' }, summary: { mcn: [10, 1, 9] } },
  framework_FTR: { metadata: { shortname: 'FTR', fullname: 'Foundational Technical Review' }, summary: { mcn: [5, 0, 0] } }
};
const frameworks = Object.keys(data);

const draw = () => render(
  <MemoryRouter><FrameworkOverview data={data} frameworks={frameworks} /></MemoryRouter>
);

const firstColumn = (container) =>
  [...container.querySelectorAll('tbody tr')].map(tr => tr.querySelector('td').textContent);

describe('FrameworkOverview', () => {
  it('has no summed "Overall Compliance" figure', () => {
    const { container } = draw();
    expect(container.textContent).not.toMatch(/Overall Compliance/i);
  });

  it('uses the framework codes, not the long short names, and "Not assessed"', () => {
    const { container } = draw();
    expect(firstColumn(container)).toEqual(['CIS', 'FTR', 'RMiT']);
    expect(container.textContent).toContain('Not assessed');
    expect(container.textContent).not.toMatch(/Not Available/i);
  });

  it('sorts by compliance rate, with not-assessed frameworks lowest', () => {
    const { container, getByText } = draw();
    fireEvent.click(getByText('Compliance rate', { selector: 'th *' }));
    expect(firstColumn(container)).toEqual(['FTR', 'RMiT', 'CIS']);
    fireEvent.click(getByText('Compliance rate', { selector: 'th *' }));
    expect(firstColumn(container)).toEqual(['CIS', 'RMiT', 'FTR']);
  });

  it('colours the rate by threshold', () => {
    const { container } = draw();
    const rows = [...container.querySelectorAll('tbody tr')];
    const rate = (i) => rows[i].querySelectorAll('td')[2];
    // CIS 90% good, RMiT 10% poor.
    expect(rate(0).innerHTML).toMatch(/status-success/);
    expect(rate(2).innerHTML).toMatch(/status-error/);
    expect(rate(1).textContent).toBe('Not assessed');
    expect(rate(0).textContent).toBe('90%');
    expect(rate(2).textContent).toBe('10%');
  });
});

describe('breadcrumbsFor', () => {
  it('gives service pages Dashboard > Service', () => {
    expect(breadcrumbsFor('/service/ec2', data).map(i => i.text)).toEqual(['Dashboard', 'EC2']);
  });

  it('gives framework pages Dashboard > Frameworks > short name', () => {
    expect(breadcrumbsFor('/framework/rmit', data)).toEqual([
      { text: 'Dashboard', href: '#/' },
      { text: 'Frameworks', href: '#/framework/overview' },
      { text: 'RMiT', href: '#/framework/rmit' }
    ]);
    expect(breadcrumbsFor('/framework/overview', data).map(i => i.text)).toEqual(['Dashboard', 'Frameworks']);
  });

  it('gives no breadcrumbs on the dashboard', () => {
    expect(breadcrumbsFor('/', data)).toBeNull();
  });
});
