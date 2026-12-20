import React from 'react';
import Badge from '@cloudscape-design/components/badge';

import { getSeverity } from '../utils/severity';

/**
 * A severity Badge in the shared severity colour. Shows the severity word,
 * or `children` (such as a count) when given.
 */
const SeverityBadge = ({ severity, children }) => {
  const sev = getSeverity(severity);
  return <Badge color={sev.badge}>{children ?? sev.label}</Badge>;
};

export default SeverityBadge;
