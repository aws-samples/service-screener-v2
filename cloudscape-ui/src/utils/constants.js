// Constants for Service Screener Cloudscape UI

// Severity words and colours live in utils/severity.js.

// Category mappings (T excluded - internal use only)
export const CATEGORY_MAIN = {
  R: 'Reliability',
  S: 'Security',
  O: 'Ops Excellence',
  P: 'Performance',
  C: 'Cost Ops'
};

// Category colors - custom styles matching FindingsPage
export const CATEGORY_COLORS = {
  S: 'red',      // Security: Red
  C: 'blue',     // Cost Optimization: Blue  
  P: 'green',    // Performance Efficiency: Green
  R: 'magenta',  // Reliability: Magenta/Pink
  O: 'orange'    // Operational Excellence: Orange
};

// Category custom styles for badges. The tag colour is the same in light and
// dark mode, so each background keeps white text at 4.5:1 or more (WCAG AA).
export const CATEGORY_STYLES = {
  S: { backgroundColor: '#d13212', color: 'white' }, // Security: Red, 5.0:1
  C: { backgroundColor: '#0073bb', color: 'white' }, // Cost Optimization: Blue, 5.0:1
  P: { backgroundColor: '#1d8102', color: 'white' }, // Performance Efficiency: Green, 5.0:1
  R: { backgroundColor: '#c7108f', color: 'white' }, // Reliability: Magenta, 5.4:1 (was #f012be, 3.8:1)
  O: { backgroundColor: '#b3500a', color: 'white' }  // Operational Excellence: Orange, 5.2:1 (was #ff851b, 2.4:1)
};
// Tags of a type the UI does not know.
export const CATEGORY_STYLE_OTHER = { backgroundColor: '#545b64', color: 'white' };

// Compliance status
export const COMPLIANCE_STATUS = {
  0: 'Not Available',
  1: 'Compliant',
  2: 'Need Attention'
};

// Compliance status colors
export const COMPLIANCE_COLORS = {
  0: 'grey',
  1: 'green',
  2: 'red'
};

// Impact tags mapping
export const IMPACT_TAGS = {
  downtime: 'Downtime Risk',
  slowness: 'Performance Impact',
  additionalCost: 'Cost Impact',
  needFullTest: 'Requires Testing'
};
