import { describe, it, expect, vi, afterEach } from 'vitest';
import { renderHook, act } from '@testing-library/react';

import { useDesktopNavigation } from '../App';

// A matchMedia stub whose "matches" the test can flip, firing 'change'.
const stubMatchMedia = (matches) => {
  const listeners = new Set();
  const mq = {
    media: '(min-width: 688px)',
    matches,
    addEventListener: (_t, fn) => listeners.add(fn),
    removeEventListener: (_t, fn) => listeners.delete(fn)
  };
  vi.stubGlobal('matchMedia', () => mq);
  return (next) => { mq.matches = next; listeners.forEach(fn => fn({ matches: next })); };
};

afterEach(() => vi.unstubAllGlobals());

describe('useDesktopNavigation', () => {
  it('opens the side navigation again when the window grows back to desktop width', () => {
    const resize = stubMatchMedia(true);
    const { result } = renderHook(() => useDesktopNavigation());
    expect(result.current[0]).toBe(true);
    act(() => resize(false));
    expect(result.current[0]).toBe(false);
    act(() => resize(true));
    expect(result.current[0]).toBe(true);
  });

  it('starts closed on a narrow window', () => {
    stubMatchMedia(false);
    const { result } = renderHook(() => useDesktopNavigation());
    expect(result.current[0]).toBe(false);
  });
});
