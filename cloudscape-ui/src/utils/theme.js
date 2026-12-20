// Light/dark mode. The reader's choice is kept in localStorage; with no
// choice saved, the mode follows the OS setting (prefers-color-scheme).
import { applyMode, Mode } from '@cloudscape-design/global-styles';

const STORAGE_KEY = 'ssv2-color-mode';

const prefersDark = () =>
  typeof window !== 'undefined'
  && typeof window.matchMedia === 'function'
  && window.matchMedia('(prefers-color-scheme: dark)').matches;

/** The saved mode ('light' or 'dark'), or null when the reader never chose. */
export const getSavedMode = () => {
  try {
    const value = window.localStorage.getItem(STORAGE_KEY);
    return value === 'dark' || value === 'light' ? value : null;
  } catch {
    // A file:// page in some browsers, or storage turned off.
    return null;
  }
};

/** The mode in use now: the saved one, else the OS setting. */
export const getColorMode = () => getSavedMode() || (prefersDark() ? 'dark' : 'light');

/** Apply a mode and remember it. */
export const setColorMode = (mode) => {
  applyMode(mode === 'dark' ? Mode.Dark : Mode.Light);
  try {
    window.localStorage.setItem(STORAGE_KEY, mode);
  } catch {
    // Not saved; the mode still applies for this visit.
  }
};

/**
 * Apply the starting mode once, before the first render. While the reader has
 * not chosen, follow OS changes too.
 */
export const initColorMode = () => {
  applyMode(getColorMode() === 'dark' ? Mode.Dark : Mode.Light);
  if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
  const query = window.matchMedia('(prefers-color-scheme: dark)');
  const follow = (event) => {
    if (!getSavedMode()) applyMode(event.matches ? Mode.Dark : Mode.Light);
  };
  if (query.addEventListener) query.addEventListener('change', follow);
};
