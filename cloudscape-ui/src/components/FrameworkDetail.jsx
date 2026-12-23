import { useState, useMemo, useEffect } from 'react';
import { useParams } from 'react-router';
import { useCollection } from '@cloudscape-design/collection-hooks';
import Container from '@cloudscape-design/components/container';
import Header from '@cloudscape-design/components/header';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Box from '@cloudscape-design/components/box';
import PieChart from '@cloudscape-design/components/pie-chart';
import BarChart from '@cloudscape-design/components/bar-chart';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Link from '@cloudscape-design/components/link';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';
import Button from '@cloudscape-design/components/button';
import Pagination from '@cloudscape-design/components/pagination';
import Tabs from '@cloudscape-design/components/tabs';
import ExpandableSection from '@cloudscape-design/components/expandable-section';
import Popover from '@cloudscape-design/components/popover';
import ProgressBar from '@cloudscape-design/components/progress-bar';
import StatusIndicator from '@cloudscape-design/components/status-indicator';

import { getFrameworkData } from '../utils/dataLoader';
import { decodeHtml, resourceText } from '../utils/htmlDecoder';
import { formatServiceName } from '../utils/formatters';
import { findingsLinkFor } from './FindingsByCheckPage';
import {
  controlsOf,
  controlLabel,
  controlStatus,
  checkStatus,
  complianceLevel,
  frameworkLabel,
  referenceSource,
  NOT_ASSESSED_HELP
} from '../utils/frameworks';

const PAGE_SIZE = 50;
// References shown before "Show more".
const REFS_SHOWN = 3;
const CHART_COLOURS = { notAssessed: '#8d99a8', compliant: '#037f0c', needAttention: '#d91515' };

const STATUS_RANK = { '-1': 0, 0: 1, 1: 2 };
// Failed checks first, then the ones that may hide a failure, then the rest; stable.
const CHECK_RANK = { fail: 0, unreadable: 1, suppressed: 2, pass: 3 };
const byCheckStatus = (checks) => checks
  .map((c, i) => [c, i])
  .sort(([a, i], [b, j]) => ((CHECK_RANK[a.status] ?? 4) - (CHECK_RANK[b.status] ?? 4)) || i - j)
  .map(([c]) => c);
// Natural order, so CloudTrail.2 sorts before CloudTrail.10.
const byId = (a, b) => a.id.localeCompare(b.id, undefined, { numeric: true, sensitivity: 'base' });

const NotAssessedHelp = () => (
  <Popover header="Not assessed" content={NOT_ASSESSED_HELP} triggerType="custom" dismissButton={false}>
    <Button variant="inline-icon" iconName="status-info" ariaLabel="What is Not assessed?" />
  </Popover>
);

// Text of a legacy description that has no check list (e.g. "manual review").
const LegacyText = ({ html }) => {
  const text = decodeHtml((html || '').replace(/<br\s*\/?>/gi, '\n').replace(/<\/(h4|dt|li|p)>/gi, '\n'))
    .replace(/<[^>]*>/g, '').trim();
  return text ? <Box color="text-body-secondary" fontSize="body-s">{text}</Box> : null;
};

const CheckLine = ({ check, data }) => {
  const st = checkStatus(check.status);
  if (check.check === '$length') {
    return (
      <StatusIndicator type={st.type}>
        {check.status === 'fail' ? 'Needs at least 1 ' : 'Has '}{formatServiceName(check.service)} resource
      </StatusIndicator>
    );
  }
  // Only failed checks have rows on the Findings page.
  const failed = check.status === 'fail';
  const finding = check.service ? data?.[check.service]?.summary?.[check.check] : null;
  const label = check.label || finding?.shortDesc || '';
  const resourceCount = finding?.__affectedResources
    ? Object.values(finding.__affectedResources).reduce((n, r) => n + (Array.isArray(r) ? r.length : 0), 0)
    : 0;
  const name = (
    <Box variant="code" display="inline">
      {check.service ? `${formatServiceName(check.service)} · ` : ''}{check.check}
    </Box>
  );
  return (
    <div>
      <StatusIndicator type={st.type} iconAriaLabel={st.label}>
        {failed && check.service
          ? <Link href={findingsLinkFor({ service: check.service, Check: check.check })} variant="primary">{name}</Link>
          : name}
        {!failed && check.status !== 'pass' && (
          <Box display="inline" color="text-status-inactive"> <span style={{ whiteSpace: 'nowrap' }}>({st.label})</span></Box>
        )}
      </StatusIndicator>
      {failed && (label || resourceCount > 0) && (
        <Box padding={{ left: 'l' }} color="text-body-secondary" fontSize="body-s">
          {label}{resourceCount > 0 && ` (${resourceCount} resource${resourceCount === 1 ? '' : 's'})`}
        </Box>
      )}
      {check.resources?.length > 0 && (
        <Box padding={{ left: 'l' }} color="text-body-secondary" fontSize="body-s">
          {check.resources.map((r, j) => (
            <div key={j}>{r.region !== null && <b>[{r.region}]</b>}{resourceText(r.names)}</div>
          ))}
        </Box>
      )}
    </div>
  );
};

// Other checks (passed, not run, ...) shown before "Show N other checks".
const OTHERS_SHOWN = 3;

const MappedChecks = ({ checks, data }) => {
  const [showAll, setShowAll] = useState(false);
  const sorted = byCheckStatus(checks);
  const failed = sorted.filter(c => c.status === 'fail');
  const others = sorted.filter(c => c.status !== 'fail');
  const hide = !showAll && others.length > OTHERS_SHOWN;
  const shown = hide ? others.slice(0, OTHERS_SHOWN) : others;
  const rest = others.slice(OTHERS_SHOWN);
  const tally = Object.entries(rest.reduce((t, c) => {
    const l = checkStatus(c.status).label.toLowerCase();
    t[l] = (t[l] || 0) + 1;
    return t;
  }, {})).map(([l, n]) => `${n} ${l}`).join(', ');
  return (
    <SpaceBetween size="xxs">
      {[...failed, ...shown].map((c, i) => <CheckLine key={i} check={c} data={data} />)}
      {others.length > OTHERS_SHOWN && (
        <Button variant="inline-link" onClick={() => setShowAll(!showAll)}>
          {showAll ? 'Show fewer checks' : `Show ${rest.length} other checks (${tally})`}
        </Button>
      )}
    </SpaceBetween>
  );
};

export const ReferenceList = ({ references }) => {
  const [showAll, setShowAll] = useState(false);
  if (!references || references.length === 0) return <Box color="text-status-inactive">-</Box>;
  const shown = showAll ? references : references.slice(0, REFS_SHOWN);
  const hidden = references.length - shown.length;
  return (
    <SpaceBetween size="xxs">
      {shown.map(r => (
        <div key={r.url} style={{ overflowWrap: 'anywhere' }}>
          <Link href={r.url} external target="_blank" rel="noopener noreferrer nofollow">{r.title}</Link>
          <Box color="text-body-secondary" fontSize="body-s">{referenceSource(r)}</Box>
        </div>
      ))}
      {(hidden > 0 || showAll) && references.length > REFS_SHOWN && (
        <Button variant="inline-link" onClick={() => setShowAll(!showAll)}>
          {showAll ? 'Show fewer' : `Show ${hidden} more`}
        </Button>
      )}
    </SpaceBetween>
  );
};

const csvCell = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;

// Window width, updated 150 ms after a resize stops.
const useWindowWidth = () => {
  const [width, setWidth] = useState(window.innerWidth);
  useEffect(() => {
    let timer;
    const onResize = () => {
      clearTimeout(timer);
      timer = setTimeout(() => setWidth(window.innerWidth), 150);
    };
    window.addEventListener('resize', onResize);
    return () => {
      clearTimeout(timer);
      window.removeEventListener('resize', onResize);
    };
  }, []);
  return width;
};

// framework_<NAME>.kpi (PBMY): counts from this report's findings, or "not evaluated".
const KpiPanel = ({ kpi }) => (
  <Container header={<Header variant="h2" description="Counted from the findings in this report.">Key metrics</Header>}>
    <ColumnLayout columns={3} variant="text-grid">
      {kpi.map(k => (
        <div key={k.id} data-testid={`kpi-${k.id}`}>
          <Box variant="awsui-key-label">{k.label}</Box>
          {k.status === 'evaluated' && typeof k.value === 'number'
            ? <Box variant="awsui-value-large">{k.value}</Box>
            : <StatusIndicator type="stopped">Not evaluated</StatusIndicator>}
          {k.note && <Box variant="small" display="block" color="text-status-inactive">{k.note}</Box>}
        </div>
      ))}
    </ColumnLayout>
  </Container>
);

/**
 * FrameworkDetail: one compliance framework, control table first, charts collapsed below.
 */
const FrameworkPage = ({ data, frameworkName }) => {
  const frameworkData = getFrameworkData(data, frameworkName);
  const [statusFilter, setStatusFilter] = useState('all');
  const windowWidth = useWindowWidth();

  const { metadata, summary } = frameworkData || {};
  const label = frameworkLabel(data, frameworkName);

  const rows = useMemo(() => controlsOf(frameworkData), [frameworkData]);

  const summaryStats = useMemo(() => {
    const [notAssessed = 0, compliant = 0, needAttention = 0] = summary?.mcn || [];
    return { notAssessed, compliant, needAttention, total: notAssessed + compliant + needAttention };
  }, [summary]);

  const categoryStats = useMemo(() => Object.entries(summary?.stats || {}).map(([category, v]) => {
    const [na, compliant, needAttention] = v;
    const assessed = compliant + needAttention;
    return {
      category, na, compliant, needAttention, assessed,
      total: na + compliant + needAttention,
      pct: assessed > 0 ? Math.round((compliant / assessed) * 100) : null
    };
  }), [summary]);

  const counts = useMemo(() => ({
    needAttention: rows.filter(r => r.status === -1).length,
    compliant: rows.filter(r => r.status === 1).length,
    notAssessed: rows.filter(r => r.status !== 1 && r.status !== -1).length
  }), [rows]);

  const tabRows = useMemo(() => rows.filter(r => {
    if (statusFilter === 'needAttention') return r.status === -1;
    if (statusFilter === 'compliant') return r.status === 1;
    if (statusFilter === 'notAssessed') return r.status !== 1 && r.status !== -1;
    return true;
  }), [rows, statusFilter]);

  const { items, collectionProps, filterProps, paginationProps, filteredItemsCount, actions } = useCollection(tabRows, {
    filtering: {
      filteringFunction: (item, text) => {
        const t = text.toLowerCase();
        return [controlLabel(item), item.category, ...item.checks.map(c => `${c.service} ${c.check}`),
          ...item.references.map(r => r.title)].some(s => (s || '').toLowerCase().includes(t));
      }
    },
    sorting: { defaultState: { sortingColumn: { sortingComparator: byId } } },
    pagination: { pageSize: PAGE_SIZE }
  });

  if (!frameworkData) {
    return (
      <Container>
        <Box textAlign="center" padding={{ vertical: 'xxl' }}>
          <Box variant="h2" color="text-status-error">Framework not found</Box>
          <Box variant="p" color="text-status-inactive">
            The framework "{frameworkName}" was not found in this report.
          </Box>
        </Box>
      </Container>
    );
  }

  const exportToCSV = () => {
    const lines = [['Control', 'Category', 'Status', 'Checks', 'References'].join(',')];
    [...tabRows].sort(byId).forEach(r => {
      lines.push([
        csvCell(controlLabel(r)),
        csvCell(r.category),
        csvCell(controlStatus(r.status).label),
        csvCell(r.checks.map(c => `${c.service ? c.service + '.' : ''}${c.check} (${checkStatus(c.status).label})`).join('; ')),
        csvCell(r.references.map(x => x.url).join(' '))
      ].join(','));
    });
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `${label}_compliance.csv`;
    a.style.visibility = 'hidden';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
  };

  // Resizable columns keep these widths; References, the last one, takes what is left.
  // Above 1280 px half of the extra room goes to Mapped checks, so long check names
  // do not break there while References is wide and empty. The table reads widths
  // only when it mounts, so it is keyed on checksWidth and redrawn after a window
  // resize; a column the user dragged goes back to these widths then.
  const checksWidth = 290 + Math.round(Math.min(300, Math.max(0, (windowWidth - 1280) / 2)));

  const columnDefinitions = [
    {
      id: 'control',
      header: 'Control',
      cell: r => <Box fontWeight="bold">{controlLabel(r)}</Box>,
      sortingComparator: byId,
      width: 140,
      minWidth: 120
    },
    {
      id: 'category',
      header: 'Category',
      cell: r => r.category.replace(/\.$/, ''),
      sortingField: 'category',
      width: 120,
      minWidth: 100
    },
    {
      id: 'status',
      header: 'Status',
      cell: r => {
        const s = controlStatus(r.status);
        return <span style={{ whiteSpace: 'nowrap' }}><StatusIndicator type={s.type}>{s.label}</StatusIndicator></span>;
      },
      sortingComparator: (a, b) => (STATUS_RANK[a.status] ?? 1) - (STATUS_RANK[b.status] ?? 1),
      width: 140,
      minWidth: 130
    },
    {
      id: 'checks',
      header: 'Mapped checks',
      cell: r => r.checks.length > 0
        ? <MappedChecks checks={r.checks} data={data} />
        : (r.legacyHtml ? <LegacyText html={r.legacyHtml} /> : <Box color="text-status-inactive">No mapped check</Box>),
      width: checksWidth,
      minWidth: 200
    },
    {
      id: 'references',
      header: 'References',
      cell: r => <ReferenceList references={r.references} />,
      width: 220,
      minWidth: 200
    }
  ];

  return (
    <SpaceBetween size="l">
      <Header
        variant="h1"
        description={
          <>
            {metadata?.description || 'Framework compliance report'}
            {metadata?._ && <> <Link href={metadata._} external variant="primary">Read more</Link></>}
          </>
        }
      >
        {metadata?.fullname ? `${metadata.fullname} (${label})` : label}
      </Header>

      {Array.isArray(frameworkData.kpi) && frameworkData.kpi.length > 0 && (
        <KpiPanel kpi={frameworkData.kpi} />
      )}

      <Table
        key={checksWidth}
        {...collectionProps}
        columnDefinitions={columnDefinitions}
        items={items}
        resizableColumns
        variant="container"
        header={
          <Header
            variant="h2"
            counter={`(${filteredItemsCount ?? tabRows.length})`}
            actions={
              <Button iconName="download" onClick={exportToCSV} disabled={tabRows.length === 0}>
                Export to CSV
              </Button>
            }
          >
            Compliance details
          </Header>
        }
        filter={
          <SpaceBetween size="xs">
            <Tabs
              activeTabId={statusFilter}
              onChange={({ detail }) => {
                setStatusFilter(detail.activeTabId);
                actions.setCurrentPage(1);
              }}
              tabs={[
                { id: 'all', label: `All (${rows.length})` },
                { id: 'needAttention', label: `Need attention (${counts.needAttention})` },
                { id: 'compliant', label: `Compliant (${counts.compliant})` },
                { id: 'notAssessed', label: `Not assessed (${counts.notAssessed})` }
              ]}
            />
            <TextFilter
              {...filterProps}
              filteringPlaceholder="Find controls, checks or references"
              filteringAriaLabel="Filter controls"
              countText={filterProps.filteringText ? `${filteredItemsCount ?? 0} matches` : undefined}
            />
          </SpaceBetween>
        }
        pagination={
          <Pagination
            {...paginationProps}
            ariaLabels={{
              nextPageLabel: 'Next page',
              previousPageLabel: 'Previous page',
              pageLabel: n => `Page ${n}`
            }}
          />
        }
        empty={<Box textAlign="center" color="inherit">No controls found</Box>}
        wrapLines
      />

      <ExpandableSection
        variant="container"
        headerText="Summary and charts"
        headerDescription={`${summaryStats.total} controls: ${summaryStats.compliant} compliant, ${summaryStats.needAttention} need attention, ${summaryStats.notAssessed} not assessed`}
        headerInfo={<NotAssessedHelp />}
      >
        <SpaceBetween size="l">
          <ColumnLayout columns={2}>
            <PieChart
              data={[
                { title: 'Compliant', value: summaryStats.compliant, color: CHART_COLOURS.compliant },
                { title: 'Need attention', value: summaryStats.needAttention, color: CHART_COLOURS.needAttention },
                { title: 'Not assessed', value: summaryStats.notAssessed, color: CHART_COLOURS.notAssessed }
              ].filter(d => d.value > 0)}
              segmentDescription={(d, sum) => `${d.value} controls, ${((d.value / sum) * 100).toFixed(1)}%`}
              ariaLabel="Compliance status distribution"
              hideFilter
              size="medium"
              variant="donut"
              innerMetricDescription="controls"
              innerMetricValue={String(summaryStats.total)}
            />
            <BarChart
              series={[
                { title: 'Compliant', type: 'bar', data: categoryStats.map(c => ({ x: c.category, y: c.compliant })), color: CHART_COLOURS.compliant },
                { title: 'Need attention', type: 'bar', data: categoryStats.map(c => ({ x: c.category, y: c.needAttention })), color: CHART_COLOURS.needAttention },
                { title: 'Not assessed', type: 'bar', data: categoryStats.map(c => ({ x: c.category, y: c.na })), color: CHART_COLOURS.notAssessed }
              ]}
              xDomain={categoryStats.map(c => c.category)}
              yDomain={[0, Math.max(1, ...categoryStats.map(c => c.total))]}
              xTitle="Category"
              yTitle="Controls"
              ariaLabel="Compliance by category"
              height={300}
              stackedBars
              hideFilter
            />
          </ColumnLayout>
          {categoryStats.length > 0 && (
            <ColumnLayout columns={2}>
              {categoryStats.map(c => {
                const lvl = complianceLevel(c.pct);
                return c.pct === null ? (
                  <Box key={c.category}>
                    <Box variant="awsui-key-label">{c.category}</Box>
                    <StatusIndicator type="stopped">Not assessed ({c.na} controls)</StatusIndicator>
                  </Box>
                ) : (
                  <ProgressBar
                    key={c.category}
                    value={c.pct}
                    label={c.category}
                    description={`${c.compliant} compliant, ${c.needAttention} need attention${c.na ? `, ${c.na} not assessed` : ''}`}
                    additionalInfo={<StatusIndicator type={lvl.type}>{c.pct}% of assessed controls</StatusIndicator>}
                  />
                );
              })}
            </ColumnLayout>
          )}
        </SpaceBetween>
      </ExpandableSection>
    </SpaceBetween>
  );
};

// One route serves every framework, so React would keep the tab, filter, sort,
// page and expanded rows of the last one. The key starts each framework fresh.
const FrameworkDetail = ({ data }) => {
  const { frameworkName } = useParams();
  return <FrameworkPage key={frameworkName} data={data} frameworkName={frameworkName} />;
};

export default FrameworkDetail;
