import React from 'react';
import Box from '@cloudscape-design/components/box';
import Container from '@cloudscape-design/components/container';
import Link from '@cloudscape-design/components/link';
import SpaceBetween from '@cloudscape-design/components/space-between';
import StatusIndicator from '@cloudscape-design/components/status-indicator';

import { formatCategory } from '../utils/formatters';
import { SEVERITY, SEVERITY_CODES } from '../utils/severity';
import SeverityBadge from './SeverityBadge';

/**
 * CategoryCard - one Well-Architected pillar, with a clickable severity
 * breakdown that deep-links into the filtered findings table.
 *
 * Severity is rendered with the shared severity Badge rather than emoji, so
 * it has the same colour as on every other page and does not depend on
 * whichever emoji font the viewer's OS ships.
 */

// Ordered high to low; words from the shared severity map.
const SEVERITY_ROWS = SEVERITY_CODES.map(code => ({
  key: SEVERITY[code].label.toLowerCase(),
  code,
  label: SEVERITY[code].label
}));

const TOTAL_COLOR = {
  S: 'text-status-error',
  C: 'text-status-info',
  P: 'text-status-success',
  R: 'text-status-error',
  O: 'text-status-warning'
};

const CategoryCard = ({ category, onClick }) => {
  const { category: categoryCode, total } = category;
  const categoryName = formatCategory(categoryCode);

  return (
    <Container
      variant="stacked"
      disableContentPaddings={false}
      header={
        <Box textAlign="center" padding={{ top: 'xs' }}>
          <Link
            onFollow={() => onClick(categoryCode)}
            fontSize="heading-s"
            variant="primary"
          >
            {categoryName}
          </Link>
        </Box>
      }
    >
      <SpaceBetween size="s">
        <Box textAlign="center">
          <Link onFollow={() => onClick(categoryCode)} variant="primary">
            <Box
              fontSize="display-l"
              fontWeight="bold"
              color={TOTAL_COLOR[categoryCode] || 'inherit'}
            >
              {total}
            </Box>
          </Link>
          <Box variant="small" color="text-body-secondary">
            {total === 1 ? 'affected resource' : 'affected resources'}
          </Box>
        </Box>

        {total > 0 ? (
          <SpaceBetween size="xxs">
            {SEVERITY_ROWS.filter(row => category[row.key] > 0).map(row => (
              <Link
                key={row.key}
                onFollow={() => onClick(categoryCode, row.code)}
                variant="secondary"
              >
                <SeverityBadge severity={row.code} /> {category[row.key]}
              </Link>
            ))}
          </SpaceBetween>
        ) : (
          <Box textAlign="center">
            <StatusIndicator type="success">No failed checks</StatusIndicator>
          </Box>
        )}
      </SpaceBetween>
    </Container>
  );
};

export default CategoryCard;
