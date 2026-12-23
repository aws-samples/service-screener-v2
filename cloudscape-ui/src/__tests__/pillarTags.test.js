import { describe, it, expect } from 'vitest';

import { CATEGORY_STYLES, CATEGORY_STYLE_OTHER } from '../utils/constants';

// WCAG 2 relative luminance and contrast ratio.
const luminance = (hex) => {
  const [r, g, b] = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map(c => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
};
const contrast = (a, b) => {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
};

describe('pillar tags', () => {
  // The tag background does not change with the theme, so one check covers light and dark.
  it.each(Object.entries({ ...CATEGORY_STYLES, other: CATEGORY_STYLE_OTHER }))(
    '%s keeps white text at 4.5:1 or more', (_code, style) => {
      expect(style.color).toBe('white');
      expect(contrast(style.backgroundColor, '#ffffff')).toBeGreaterThanOrEqual(4.5);
    }
  );
});
