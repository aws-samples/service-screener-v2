import React from 'react';
import { Sankey, ResponsiveContainer, Tooltip } from 'recharts';

/**
 * SankeyDiagram component (Recharts)
 *
 * @param {Object} props
 * @param {{nodes: Array<{name: string, href?: string}>, links: Array<{source: number, target: number, value: number}>}} props.data
 *   A node with an href is drawn as a link that opens in a new tab.
 * @param {number} props.height - Diagram height in px
 * @param {string} props.ariaLabel - Accessible name for the diagram
 */
const SankeyDiagram = ({ data, height = 300, ariaLabel = 'Sankey diagram' }) => {
  const nodes = Array.isArray(data?.nodes) ? data.nodes : [];
  const links = Array.isArray(data?.links) ? data.links.filter(l => l && l.value > 0) : [];
  if (nodes.length === 0 || links.length === 0) {
    return null;
  }

  const renderNode = ({ x, y, width, height: h, index, payload }) => {
    const node = nodes[index] || payload || {};
    const leftSide = x < 200;
    const label = (
      <text
        x={leftSide ? x + width + 6 : x - 6}
        y={y + h / 2}
        textAnchor={leftSide ? 'start' : 'end'}
        dominantBaseline="middle"
        fontSize="12"
        fill={node.href ? '#0972d3' : '#232f3e'}
        textDecoration={node.href ? 'underline' : undefined}
      >
        {payload?.name ?? node.name}
      </text>
    );
    return (
      <g>
        <rect x={x} y={y} width={width} height={h} fill="#0073bb" stroke="#005a9f" strokeWidth={1} />
        {node.href ? (
          <a href={node.href} target="_blank" rel="noopener noreferrer">{label}</a>
        ) : label}
      </g>
    );
  };

  return (
    <div role="img" aria-label={ariaLabel} style={{ width: '100%', height: `${height}px` }}>
      <ResponsiveContainer width="100%" height="100%">
        <Sankey
          data={{ nodes: nodes.map(n => ({ name: n.name })), links }}
          nodeWidth={15}
          nodePadding={14}
          margin={{ top: 10, right: 10, bottom: 10, left: 10 }}
          node={renderNode}
        >
          <Tooltip />
        </Sankey>
      </ResponsiveContainer>
    </div>
  );
};

export default SankeyDiagram;
