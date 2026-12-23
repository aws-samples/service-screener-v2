import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import { HashRouter, MemoryRouter, Routes, Route } from 'react-router';

import Dashboard from '../components/Dashboard';
import RiskSummary from '../components/RiskSummary';
import ServiceDetail from '../components/ServiceDetail';
import { getSeverity, SEVERITY, SEVERITY_CODES } from '../utils/severity';
import { REPORT } from './fixtures/report';
import {
  colorBackgroundNotificationSeverityHigh,
  colorBackgroundNotificationSeverityMedium,
  colorBackgroundNotificationSeverityLow,
  colorBackgroundNotificationSeverityNeutral
} from '@cloudscape-design/design-tokens';

// Badge renders its colour as data, so the test reads the colour each page asked for.
vi.mock('@cloudscape-design/components/badge', () => ({
  default: ({ color, children }) => <span data-testid="badge" data-color={color}>{children}</span>
}));

const SEVERITY_BADGE_COLOURS = SEVERITY_CODES.map(code => SEVERITY[code].badge);

// Every badge in a severity colour, and every badge that names a severity.
const severityBadges = (container) => [...container.querySelectorAll('[data-testid="badge"]')]
  .filter(b => SEVERITY_BADGE_COLOURS.includes(b.dataset.color) || getSeverity(b.textContent).code);

const expectOnePalette = (container) => {
  const badges = severityBadges(container);
  expect(badges.length).toBeGreaterThan(0);
  badges
    .filter(b => getSeverity(b.textContent).code)
    .forEach(b => expect(b.dataset.color).toBe(getSeverity(b.textContent).badge));
  return new Set(badges.map(b => b.dataset.color));
};

afterEach(() => { delete window.__REPORT_DATA__; });

describe('one severity palette on every page', () => {
  it('Dashboard draws severity totals and counts as shared severity badges', () => {
    const { container } = render(<HashRouter><Dashboard data={REPORT} /></HashRouter>);
    const colours = expectOnePalette(container);

    ['severity-high', 'severity-medium', 'severity-low'].forEach(c => expect(colours).toContain(c));
  });

  it('Risk Summary uses the same badges', () => {
    const { container } = render(<HashRouter><RiskSummary data={REPORT} /></HashRouter>);
    const colours = expectOnePalette(container);

    expect(colours).toContain('severity-high');
  });

  it('a service page uses the same badges', async () => {
    window.__REPORT_DATA__ = REPORT;
    const { container } = render(
      <MemoryRouter initialEntries={['/service/ec2']}>
        <Routes><Route path="/service/:serviceName" element={<ServiceDetail />} /></Routes>
      </MemoryRouter>
    );
    await screen.findByText('openSecurityGroup');

    expect(expectOnePalette(container)).toContain('severity-high');
  });

  it('charts use the badge colours as design tokens, so they follow dark mode', () => {
    expect(SEVERITY_CODES.map(code => SEVERITY[code].chart))
      .toEqual([
        colorBackgroundNotificationSeverityHigh,
        colorBackgroundNotificationSeverityMedium,
        colorBackgroundNotificationSeverityLow,
        colorBackgroundNotificationSeverityNeutral
      ]);
    SEVERITY_CODES.forEach(code => expect(SEVERITY[code].chart).toMatch(/^var\(--/));
  });
});
