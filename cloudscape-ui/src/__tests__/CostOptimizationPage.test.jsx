import { describe, it, expect } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/react';

import CostOptimizationPage from '../components/CostOptimizationPage';

const DATA = {
  customPage_coh: {
    executive_summary: {
      total_monthly_savings: 120,
      total_annual_savings: 1440,
      total_recommendations: 1,
      high_priority_count: 0
    },
    recommendations: [
      {
        title: 'Stop idle instance',
        implementation_effort: 'low',
        monthly_savings: 120,
        service: 'EC2'
      }
    ]
  }
};

// The SpaceBetween item wrapper closest to an element. Cloudscape gives every
// direct child of SpaceBetween its own wrapper with a class containing "child".
const itemOf = (el) => el.closest('[class*="awsui_child_"]');

describe('CostOptimizationPage roadmap', () => {
  // React 19: Cloudscape no longer flattens fragments inside SpaceBetween, so a
  // fragment there puts all its children in one item with no gap between them.
  it('keeps a gap between the phase metrics and the key recommendations', async () => {
    render(<CostOptimizationPage data={DATA} />);
    fireEvent.click(await screen.findByRole('tab', { name: 'Overview' }));

    const metrics = await screen.findByText('Expected Savings');
    const keyRecs = screen.getByText('Key Recommendations');

    expect(itemOf(metrics)).not.toBeNull();
    expect(itemOf(keyRecs)).not.toBeNull();
    expect(itemOf(metrics)).not.toBe(itemOf(keyRecs));
  });
});
