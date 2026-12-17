import React from 'react';
import Container from '@cloudscape-design/components/container';
import Header from '@cloudscape-design/components/header';
import Box from '@cloudscape-design/components/box';
import Table from '@cloudscape-design/components/table';
import Link from '@cloudscape-design/components/link';
import SpaceBetween from '@cloudscape-design/components/space-between';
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

const columnDefinitions = [
  {
    id: 'pathway',
    header: 'Pathway',
    cell: p => (
      <Link href={pathwayLink(p)} target="_blank" ariaLabel={`Open ${p.check} findings in a new tab`}>
        {p.name}
      </Link>
    )
  },
  { id: 'service', header: 'Service', cell: p => p.service },
  { id: 'count', header: 'Resources', cell: p => p.count },
  { id: 'target', header: 'Suggested target', cell: p => p.target || '-' },
  { id: 'why', header: 'Why', cell: p => p.why || '-' }
];

/**
 * ModernizePage component
 * Groups this scan's active findings into modernization tracks
 * (data.customPage_modernize, built by Modernize.buildPathways).
 */
const ModernizePage = ({ data }) => {
  const pageData = data?.customPage_modernize || {};
  const tracks = Array.isArray(pageData.tracks) ? pageData.tracks : [];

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
              <Header variant="h2" counter={`(${track.count})`} description={track.description}>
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
                columnDefinitions={columnDefinitions}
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
