// One severity map for every page, so a severity reads the same word and
// colour on the Dashboard, Risk Summary, a service page and the findings pages.
import {
  colorBackgroundNotificationSeverityHigh,
  colorBackgroundNotificationSeverityMedium,
  colorBackgroundNotificationSeverityLow,
  colorBackgroundNotificationSeverityNeutral,
  colorChartsStatusNeutral
} from '@cloudscape-design/design-tokens';

// Every page shows severity as a Badge in the `badge` colour; there is no
// second palette (StatusIndicator has no yellow, so it cannot match Low).
//
//   label      the word shown next to every finding
//   badge      Cloudscape Badge colour token
//   chart      the same colour as a Cloudscape design token (a CSS variable),
//              for charts and bars; follows light and dark mode
//   rank       higher is worse; sorts High first

export const SEVERITY = {
  H: { code: 'H', label: 'High', badge: 'severity-high', chart: colorBackgroundNotificationSeverityHigh, rank: 4 },
  M: { code: 'M', label: 'Medium', badge: 'severity-medium', chart: colorBackgroundNotificationSeverityMedium, rank: 3 },
  L: { code: 'L', label: 'Low', badge: 'severity-low', chart: colorBackgroundNotificationSeverityLow, rank: 2 },
  I: { code: 'I', label: 'Informational', badge: 'severity-neutral', chart: colorBackgroundNotificationSeverityNeutral, rank: 1 }
};

// High first.
export const SEVERITY_CODES = ['H', 'M', 'L', 'I'];

const UNKNOWN = { code: '', label: 'Unknown', badge: 'grey', chart: colorChartsStatusNeutral, rank: 0 };

const BY_WORD = {
  high: 'H',
  medium: 'M',
  low: 'L',
  info: 'I',
  informational: 'I'
};

/**
 * Look up a severity by code ('H') or word ('High', 'informational').
 * @param {string} value - Severity code or word
 * @returns {Object} Entry of SEVERITY, or an "Unknown" entry
 */
export const getSeverity = (value) => {
  if (!value) return UNKNOWN;
  const key = String(value).trim();
  const code = SEVERITY[key.toUpperCase()] && key.length === 1
    ? key.toUpperCase()
    : BY_WORD[key.toLowerCase()];
  return SEVERITY[code] || UNKNOWN;
};

/**
 * Compare two severities, worst first.
 */
export const compareSeverity = (a, b) => getSeverity(b).rank - getSeverity(a).rank;
