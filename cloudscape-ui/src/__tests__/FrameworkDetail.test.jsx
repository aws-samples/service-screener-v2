import { describe, it, expect } from 'vitest';
import { render } from '@testing-library/react';
import { MemoryRouter, Routes, Route } from 'react-router-dom';

import FrameworkDetail from '../components/FrameworkDetail';

// Description HTML as frameworks/Framework.py formatCheckAndLinks builds it:
// resource names are HTML-escaped by the server.
const describe_ = (names) =>
  "<dl><dt class='text-danger'><i class='fas fa-times'></i> [X.1] - Check one</dt>" +
  `<ul><li><b>[us-east-1]</b>${names}</li></ul></dd>` +
  "<dt class='text-success'><i class='fas fa-check'></i> [X.2]</i></dt></dl>";

const report = (description) => ({
  framework_TEST: {
    metadata: { fullname: 'Test framework', description: 'Test' },
    summary: { mcn: [0, 1, 1] },
    details: [['Category', 'Rule-1', -1, description, '']]
  }
});

const draw = (data) => render(
  <MemoryRouter initialEntries={['/framework/TEST']}>
    <Routes>
      <Route path="/framework/:frameworkName" element={<FrameworkDetail data={data} />} />
    </Routes>
  </MemoryRouter>
);

describe('FrameworkDetail resource lists', () => {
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
});
