import { describe, it, expect } from 'vitest';
import { render } from '@testing-library/react';
import { HashRouter } from 'react-router';

import ServiceScreenerSideNav from '../components/SideNavigation';
import { REPORT } from './fixtures/report';

const draw = (services, data) => render(
  <HashRouter><ServiceScreenerSideNav services={services} data={data} /></HashRouter>
);

const serviceLinks = (container) => [...container.querySelectorAll('a[href^="#/service/"]')];

describe('SideNavigation services', () => {
  it('shows AWS service names in proper case, sorted by that name', () => {
    const { container } = draw(['ec2', 's3', 'accessanalyzer', 'guardduty'], {});
    const names = serviceLinks(container).map(a => a.textContent);

    expect(names).toEqual(['Access Analyzer', 'EC2', 'GuardDuty', 'S3']);
  });

  it('writes the RMiT framework in its own case', () => {
    const { container } = render(
      <HashRouter><ServiceScreenerSideNav frameworks={['framework_RMIT', 'framework_CIS']} data={{}} /></HashRouter>
    );
    const names = [...container.querySelectorAll('a[href^="#/framework/"]')].map(a => a.textContent);

    expect(names).toContain('RMiT');
    expect(names).toContain('CIS');
  });

  it('keeps the service key in the link', () => {
    const { container } = draw(['accessanalyzer'], {});

    expect(serviceLinks(container)[0].getAttribute('href')).toBe('#/service/accessanalyzer');
  });

  it('shows the finding count next to a service with findings', () => {
    const { container } = draw(['ec2', 'efs'], { ...REPORT, efs: { summary: {} } });
    const items = [...container.querySelectorAll('li')];
    const ec2 = items.find(li => li.textContent.startsWith('EC2'));
    const efs = items.find(li => li.textContent.startsWith('EFS'));

    expect(ec2.textContent).toBe('EC23');
    expect(efs.textContent).toBe('EFS');
  });

  it('names the count as failed checks, the service page label', () => {
    const { container } = draw(['ec2'], REPORT);
    const count = container.querySelector('[aria-label$="failed checks"]');

    expect(count.getAttribute('aria-label')).toBe('3 failed checks');
    expect(count.getAttribute('title')).toBe('3 failed checks');
  });
});
