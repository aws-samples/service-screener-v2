import React from 'react';
import Badge from '@cloudscape-design/components/badge';
import Box from '@cloudscape-design/components/box';
import CopyToClipboard from '@cloudscape-design/components/copy-to-clipboard';
import ExpandableSection from '@cloudscape-design/components/expandable-section';
import Icon from '@cloudscape-design/components/icon';
import KeyValuePairs from '@cloudscape-design/components/key-value-pairs';
import Link from '@cloudscape-design/components/link';
import SpaceBetween from '@cloudscape-design/components/space-between';

import { formatCategory, countAffectedResources } from '../utils/formatters';
import { renderHtml, resourceText } from '../utils/htmlDecoder';
import RemediationSection from './RemediationSection';
import SeverityBadge from './SeverityBadge';

// Impact flags on a check: `text` is the pill word, `label` its tooltip,
// `hint` the legend line. Pills are Cloudscape Badges, so they follow the
// light/dark theme; the icon is SVG, so nothing needs an emoji font.
export const IMPACT = {
  quickWin: { icon: 'thumbs-up', text: 'Quick win', label: 'Quick Win', color: 'green', hint: 'No downtime, cost, or testing required' },
  cliFix: { icon: 'command-prompt', text: 'CLI fix', label: 'A single AWS CLI command can fix this finding', color: 'green' },
  downtime: { icon: 'status-stopped', text: 'Downtime', label: 'Downtime Required', color: 'red', hint: 'Requires service downtime' },
  cost: { icon: 'arrow-up', text: 'Extra cost', label: 'Additional Cost', color: 'severity-medium', hint: 'Additional costs incurred' },
  savings: { icon: 'arrow-down', text: 'Saves cost', label: 'Cost Savings', color: 'green', hint: 'Potential cost savings' },
  testing: { icon: 'bug', text: 'Test', label: 'Testing Required', color: 'blue', hint: 'Testing required' },
  performance: { icon: 'status-in-progress', text: 'Performance', label: 'Performance Impact', color: 'grey', hint: 'Performance impact' }
};

export const ImpactPill = ({ icon, text, color, label }) => (
  <span title={label || text}>
    <Badge color={color}>
      <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px', whiteSpace: 'nowrap' }}>
        <span aria-hidden="true" style={{ display: 'inline-flex' }}>
          <Icon name={icon} size="small" />
        </span>
        {text}
      </span>
    </Badge>
  </span>
);

/** A check that needs no downtime, extra cost or full test. */
export const isQuickWin = (finding) =>
  finding.downtime === 0 && finding.additionalCost === 0 && finding.needFullTest === 0;

/** The impact pills for one check, in a fixed order. */
export const getImpactIndicators = (finding) => {
  const indicators = [];
  if (finding.downtime !== 0) indicators.push({ ...IMPACT.downtime, type: 'downtime' });
  if (finding.additionalCost === 1) indicators.push({ ...IMPACT.cost, type: 'cost' });
  else if (finding.additionalCost === -1) indicators.push({ ...IMPACT.savings, type: 'savings' });
  if (finding.needFullTest !== 0) {
    indicators.push(finding.needFullTest === 1
      ? { ...IMPACT.testing, type: 'testing' }
      : { ...IMPACT.testing, type: 'testing', text: 'Maybe test', label: 'Testing Maybe Required' });
  }
  if (finding.slowness !== 0) indicators.push({ ...IMPACT.performance, type: 'performance' });
  return indicators;
};

/**
 * Documentation links of a check. `__links` is a list of `<a href>` strings,
 * sometimes JSON-encoded. Only http(s) links are kept.
 */
export const parseLinks = (rawLinks) => {
  let links = rawLinks;
  if (typeof links === 'string') {
    try {
      links = JSON.parse(links);
    } catch {
      links = [links];
    }
  }
  if (!Array.isArray(links)) return [];

  return links.map((html, index) => {
    const doc = new DOMParser().parseFromString(String(html), 'text/html');
    const anchor = doc.querySelector('a');
    const href = anchor ? anchor.getAttribute('href') : String(html);
    let domain = '';
    try {
      const url = new URL(href);
      if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
      domain = url.hostname.replace(/^www\./, '');
    } catch {
      return null;
    }
    const title = anchor?.textContent || `Reference ${index + 1}`;
    return { href, title: domain ? `(${domain}) ${title}` : title };
  }).filter(Boolean);
};

/**
 * Everything about one failed check: description, impact, the affected
 * resources per region (count and copy), the CLI fix and documentation.
 * Shown in the service page's split panel.
 */
const FindingDetail = ({ finding }) => {
  const resources = finding.__affectedResources || {};
  const regions = Object.keys(resources).sort();
  const total = countAffectedResources(resources);
  const links = parseLinks(finding.__links);
  const impacts = getImpactIndicators(finding);

  return (
    <SpaceBetween size="l">
      <KeyValuePairs
        columns={3}
        items={[
          { label: 'Severity', value: <SeverityBadge severity={finding.criticality} /> },
          { label: 'Pillar', value: formatCategory(finding.__categoryMain) || '-' },
          { label: 'Affected resources', value: total }
        ]}
      />

      {(isQuickWin(finding) || finding.remediation || impacts.length > 0) && (
        <SpaceBetween size="xs" direction="horizontal">
          {isQuickWin(finding) && <ImpactPill {...IMPACT.quickWin} />}
          {finding.remediation && <ImpactPill {...IMPACT.cliFix} />}
          {impacts.map(indicator => <ImpactPill key={indicator.type} {...indicator} />)}
        </SpaceBetween>
      )}

      <div>
        <Box variant="awsui-key-label">Description</Box>
        <Box variant="p">
          <span dangerouslySetInnerHTML={renderHtml(finding['^description'] || finding.shortDesc)} />
        </Box>
      </div>

      {regions.length > 0 && (
        <div>
          <Box variant="awsui-key-label">Affected resources by region</Box>
          <SpaceBetween size="xs">
            {regions.map(region => {
              const ids = (Array.isArray(resources[region]) ? resources[region] : [resources[region]]).map(resourceText);
              return (
                <ExpandableSection
                  key={region}
                  headerText={`${region} (${ids.length})`}
                  defaultExpanded={regions.length === 1}
                >
                  <SpaceBetween size="xs">
                    <CopyToClipboard
                      variant="button"
                      textToCopy={ids.join('\n')}
                      copyButtonText={`Copy ${ids.length} ${ids.length === 1 ? 'ID' : 'IDs'}`}
                      copyButtonAriaLabel={`Copy ${ids.length} resource IDs in ${region}`}
                      copySuccessText={`Copied ${ids.length} resource IDs`}
                      copyErrorText="Could not copy"
                    />
                    <Box variant="code" fontSize="body-s">
                      {ids.map(id => <div key={id}>{id}</div>)}
                    </Box>
                  </SpaceBetween>
                </ExpandableSection>
              );
            })}
          </SpaceBetween>
        </div>
      )}

      <RemediationSection finding={finding} />

      {links.length > 0 && (
        <div>
          <Box variant="awsui-key-label">Documentation</Box>
          <SpaceBetween size="xxs">
            {links.map(link => (
              <Link key={link.href} href={link.href} external>{link.title}</Link>
            ))}
          </SpaceBetween>
        </div>
      )}
    </SpaceBetween>
  );
};

export default FindingDetail;
