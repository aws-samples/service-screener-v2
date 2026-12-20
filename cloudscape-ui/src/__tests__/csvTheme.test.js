import { describe, it, expect, beforeEach, vi } from 'vitest';

import { csvCell, toCsv } from '../utils/csv';

describe('csv', () => {
  it('quotes cells and doubles inner quotes', () => {
    expect(csvCell('a "b", c')).toBe('"a ""b"", c"');
    expect(csvCell(null)).toBe('""');
    expect(csvCell(3)).toBe('"3"');
  });

  it('defuses text a spreadsheet would run as a formula', () => {
    ['=1+1', '+cmd', '-2', '@SUM(A1)'].forEach(value =>
      expect(csvCell(value)).toBe(`"'${value}"`));
  });

  it('writes a header line then one line per row', () => {
    const csv = toCsv([{ header: 'A', value: r => r.a }, { header: 'B', value: r => r.b }], [{ a: 1, b: 'x' }]);
    expect(csv).toBe('"A","B"\r\n"1","x"');
  });
});

describe('colour mode', () => {
  const applyMode = vi.fn();

  beforeEach(() => {
    vi.resetModules();
    applyMode.mockReset();
    vi.doMock('@cloudscape-design/global-styles', () => ({ applyMode, Mode: { Light: 'light', Dark: 'dark' } }));
    window.localStorage.clear();
  });

  const matchMedia = (dark) => {
    window.matchMedia = vi.fn(() => ({ matches: dark, addEventListener: vi.fn() }));
  };

  it('follows the OS setting when the reader never chose', async () => {
    matchMedia(true);
    const theme = await import('../utils/theme');

    expect(theme.getColorMode()).toBe('dark');
    theme.initColorMode();
    expect(applyMode).toHaveBeenLastCalledWith('dark');
  });

  it('remembers the reader\'s choice over the OS setting', async () => {
    matchMedia(true);
    const theme = await import('../utils/theme');

    theme.setColorMode('light');
    expect(window.localStorage.getItem('ssv2-color-mode')).toBe('light');
    expect(theme.getColorMode()).toBe('light');
    theme.initColorMode();
    expect(applyMode).toHaveBeenLastCalledWith('light');
  });

  it('ignores a bad saved value', async () => {
    matchMedia(false);
    window.localStorage.setItem('ssv2-color-mode', 'purple');
    const theme = await import('../utils/theme');

    expect(theme.getColorMode()).toBe('light');
  });
});
