import React from 'react';
import Container from '@cloudscape-design/components/container';
import Header from '@cloudscape-design/components/header';
import Box from '@cloudscape-design/components/box';
import Table from '@cloudscape-design/components/table';
import Link from '@cloudscape-design/components/link';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Badge from '@cloudscape-design/components/badge';
import SankeyDiagram from './SankeyDiagram';
import { findingsLinkFor } from './FindingsByCheckPage';

/**
 * Link to the Findings page filtered to a pathway's check.
 * @param {{service: string, check: string}} pathway
 * @returns {string} e.g. "#/page/findings?service=EC2&check=EC2Graviton"
 */
export const pathwayLink = (pathway) => findingsLinkFor({ service: pathway.service, Check: pathway.check });

/**
 * Sankey data for one track: track -> pathway -> suggested target.
 * Pathway nodes link to their findings. Pathways that share a target share its node.
 * @param {Object} track - { name, count, pathways: [{ name, count, target, service, check }] }
 * @returns {{nodes: Array<{name: string, href?: string}>, links: Array<Object>}}
 */
export const trackToSankey = (track) => {
  const nodes = [{ name: `${track.name} (${track.count})` }];
  const links = [];
  const targetIndex = new Map();
  (track.pathways || []).forEach(p => {
    const pIdx = nodes.length;
    nodes.push({ name: `${p.name} (${p.count})`, href: pathwayLink(p) });
    links.push({ source: 0, target: pIdx, value: p.count });
    const target = p.target || 'Review';
    if (!targetIndex.has(target)) {
      targetIndex.set(target, nodes.length);
      nodes.push({ name: target });
    }
    links.push({ source: pIdx, target: targetIndex.get(target), value: p.count });
  });
  return { nodes, links };
};

const usd = new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD' });

/**
 * Estimated monthly savings as text, e.g. "$1,234.50/month".
 * @param {number} amount
 * @returns {string}
 */
export const formatSavings = (amount) => `${usd.format(amount)}/month`;

const hasSavings = (x) => typeof x?.savings === 'number' && x.savings > 0;

/**
 * Evidence badges for a pathway row. 'confirmed' (match pathways only) counts
 * the resources found in SSM Inventory; the rest are Likely (ports only).
 * Rows without 'confirmed' keep the plain Likely badge when marked likely.
 * @param {Object} p pathway
 * @returns {Array<{label: string, color: string}>}
 */
export const evidenceBadges = (p) => {
  const count = Number.isInteger(p?.count) ? p.count : 0;
  if (!Number.isInteger(p?.confirmed)) {
    return p?.likely ? [{ label: 'Likely', color: 'blue' }] : [];
  }
  const confirmed = Math.min(Math.max(p.confirmed, 0), count);
  if (confirmed === 0) return [{ label: 'Likely', color: 'blue' }];
  if (confirmed === count) return [{ label: 'Confirmed', color: 'green' }];
  return [
    { label: `${confirmed} confirmed`, color: 'green' },
    { label: `${count - confirmed} likely`, color: 'blue' }
  ];
};

const baseColumns = [
  {
    id: 'pathway',
    header: 'Pathway',
    cell: p => (
      <SpaceBetween direction="horizontal" size="xs">
        <Link href={pathwayLink(p)} target="_blank" ariaLabel={`Open ${p.check} findings in a new tab`}>
          {p.name}
        </Link>
        {evidenceBadges(p).map(b => <Badge key={b.label} color={b.color}>{b.label}</Badge>)}
      </SpaceBetween>
    )
  },
  { id: 'service', header: 'Service', cell: p => p.service },
  { id: 'count', header: 'Resources', cell: p => p.count },
  { id: 'target', header: 'Suggested target', cell: p => p.target || '-' },
  { id: 'why', header: 'Why', cell: p => p.why || '-' }
];

const savingsColumn = {
  id: 'savings',
  // COH savings of any recommendation on the pathway's resources, not of this
  // specific move; one recommendation can show on several rows.
  header: 'COH savings on these resources',
  cell: p => (hasSavings(p) ? formatSavings(p.savings) : '-')
};

/**
 * Table columns for a track. The savings column is only shown when
 * Cost Optimization Hub matched at least one of the track's resources.
 * @param {Object} track
 * @returns {Array<Object>}
 */
export const columnsFor = (track) => (hasSavings(track) ? [...baseColumns, savingsColumn] : baseColumns);

/**
 * ModernizePage component
 * Groups this scan's active findings into modernization tracks
 * (data.customPage_modernize, built by Modernize.buildPathways).
 */
const ModernizePage = ({ data }) => {
  const pageData = data?.customPage_modernize || {};
  const tracks = Array.isArray(pageData.tracks) ? pageData.tracks : [];
  const anyLikely = tracks.some(t => (t.pathways || []).some(p => p.likely));

  return (
    <SpaceBetween size="l">
      <Container header={<Header variant="h1">Modernization Recommendations</Header>}>
        <Box variant="p">
          Possible modernization pathways, built from the findings of this scan.
          Each count is the number of resources a check flagged (suppressed findings are left out).
          Only the services in this scan are counted.
        </Box>
        <Box variant="p">
          Next step: open a pathway to list its resources on the Findings page, then plan the move
          to the suggested target. Start with End of life / support: those resources no longer get security patches.
        </Box>
        {anyLikely && (
          <Box variant="p">
            Confirmed means SSM Inventory lists the server package on the instance.
            Likely means the instance has no inventory, so it is inferred from the ports its security groups accept.
            Confirm Likely rows on the instance.
          </Box>
        )}
        {hasSavings(pageData) && (
          <Box variant="p">
            Estimated savings from Cost Optimization Hub for the flagged resources: <b>{formatSavings(pageData.savings)}</b>.
            Each recommendation is counted once in the totals. A row shows the savings of any
            COH recommendation on its resources, not only this move, so one recommendation can
            show on several rows.
          </Box>
        )}
      </Container>

      {tracks.length === 0 ? (
        <Container>
          <Box textAlign="center" color="inherit" padding="l">
            <b>No modernization pathways</b>
            <Box variant="p" color="inherit">
              {pageData.error
                ? `Modernize data is not available: ${pageData.error}.`
                : 'No resource in this scan was flagged by a modernization check.'}
            </Box>
          </Box>
        </Container>
      ) : tracks.map(track => {
        const sankey = trackToSankey(track);
        const rows = Math.max(track.pathways.length, sankey.nodes.length - track.pathways.length - 1);
        return (
          <Container
            key={track.id}
            header={
              <Header
                variant="h2"
                counter={`(${track.count})`}
                description={hasSavings(track)
                  ? `${track.description} Estimated savings (Cost Optimization Hub): ${formatSavings(track.savings)}.`
                  : track.description}
              >
                {track.name}
              </Header>
            }
          >
            <SpaceBetween size="m">
              <SankeyDiagram
                data={sankey}
                height={Math.max(160, rows * 48)}
                ariaLabel={`${track.name} pathways diagram`}
              />
              <Table
                variant="embedded"
                wrapLines
                columnDefinitions={columnsFor(track)}
                items={track.pathways}
                trackBy="id"
                ariaLabels={{ tableLabel: `${track.name} pathways` }}
              />
            </SpaceBetween>
          </Container>
        );
      })}
    </SpaceBetween>
  );
};

export default ModernizePage;
