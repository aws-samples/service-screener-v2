import React, { useMemo, useState } from 'react';
import { useCollection } from '@cloudscape-design/collection-hooks';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import CollectionPreferences from '@cloudscape-design/components/collection-preferences';
import Header from '@cloudscape-design/components/header';
import Link from '@cloudscape-design/components/link';
import Pagination from '@cloudscape-design/components/pagination';
import PropertyFilter from '@cloudscape-design/components/property-filter';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Table from '@cloudscape-design/components/table';

import { countAffectedResources, formatCategory } from '../utils/formatters';
import { decodeHtml, resourceText } from '../utils/htmlDecoder';
import { getSeverity } from '../utils/severity';
import { toCsv, downloadCsv } from '../utils/csv';
import EmptyState from './EmptyState';
import SeverityBadge from './SeverityBadge';
import { isQuickWin } from './FindingDetail';

const EMPTY_QUERY = { tokens: [], operation: 'and' };

// Text of a field that may carry HTML, for table cells, filters and CSV.
const plainText = (html) => {
  if (!html) return '';
  return new DOMParser().parseFromString(decodeHtml(String(html)), 'text/html').body.textContent || '';
};

/** One table row per failed check, with string fields to filter on. */
export const toRows = (findings) => findings.map(finding => {
  const resources = finding.__affectedResources || {};
  return {
    finding,
    ruleName: finding.ruleName,
    severity: getSeverity(finding.criticality).label,
    rank: getSeverity(finding.criticality).rank,
    title: plainText(finding.shortDesc),
    description: plainText(finding['^description']),
    pillar: formatCategory(finding.__categoryMain) || '',
    resourcesCount: countAffectedResources(resources),
    regions: Object.keys(resources).sort().join(', '),
    quickWin: isQuickWin(finding) ? 'Yes' : 'No',
    cliFix: finding.remediation ? 'Yes' : 'No'
  };
});

const YES = <StatusIndicator type="success">Yes</StatusIndicator>;
const DASH = <Box color="text-status-inactive">—</Box>;

// Severity first, then the check touching more resources, then by name.
const bySeverity = (a, b) => (a.rank - b.rank)
  || (a.resourcesCount - b.resourcesCount)
  || b.ruleName.localeCompare(a.ruleName);

const COLUMNS = (onOpen) => [
  {
    id: 'severity',
    header: 'Severity',
    cell: row => <SeverityBadge severity={row.finding.criticality} />,
    sortingField: 'rank',
    sortingComparator: bySeverity,
    width: 120
  },
  {
    id: 'check',
    header: 'Check',
    cell: row => <Link onFollow={(event) => { event.preventDefault(); onOpen(row); }}>{row.ruleName}</Link>,
    sortingField: 'ruleName',
    isRowHeader: true,
    width: 240
  },
  { id: 'title', header: 'Title', cell: row => row.title || '-', sortingField: 'title', minWidth: 200 },
  { id: 'pillar', header: 'Pillar', cell: row => row.pillar || '-', sortingField: 'pillar', width: 140 },
  {
    id: 'resources',
    header: 'Affected resources',
    cell: row => row.resourcesCount,
    sortingField: 'resourcesCount',
    width: 120
  },
  { id: 'quickWin', header: 'Quick win', cell: row => (row.quickWin === 'Yes' ? YES : DASH), sortingField: 'quickWin', width: 110 },
  { id: 'cliFix', header: 'CLI fix', cell: row => (row.cliFix === 'Yes' ? YES : DASH), sortingField: 'cliFix', width: 115 },
  { id: 'regions', header: 'Regions', cell: row => row.regions || '-', sortingField: 'regions' }
];

const FILTERING_PROPERTIES = [
  { key: 'severity', propertyLabel: 'Severity', groupValuesLabel: 'Severity values', operators: ['=', '!='] },
  { key: 'ruleName', propertyLabel: 'Check', groupValuesLabel: 'Check values', operators: [':', '!:', '=', '!='] },
  { key: 'title', propertyLabel: 'Title', groupValuesLabel: 'Title values', operators: [':', '!:'] },
  { key: 'pillar', propertyLabel: 'Pillar', groupValuesLabel: 'Pillar values', operators: ['=', '!='] },
  { key: 'quickWin', propertyLabel: 'Quick win', groupValuesLabel: 'Quick win values', operators: ['='] },
  { key: 'cliFix', propertyLabel: 'CLI fix', groupValuesLabel: 'CLI fix values', operators: ['='] },
  { key: 'regions', propertyLabel: 'Region', groupValuesLabel: 'Region values', operators: [':', '!:'] },
  { key: 'description', propertyLabel: 'Description', groupValuesLabel: 'Description values', operators: [':', '!:'] }
];

const CSV_COLUMNS = [
  { header: 'Severity', value: row => row.severity },
  { header: 'Check', value: row => row.ruleName },
  { header: 'Title', value: row => row.title },
  { header: 'Pillar', value: row => row.pillar },
  { header: 'Affected resources', value: row => row.resourcesCount },
  { header: 'Regions', value: row => row.regions },
  { header: 'Quick win', value: row => row.quickWin },
  { header: 'CLI fix', value: row => row.cliFix },
  { header: 'CLI command', value: row => row.finding.remediation || '' },
  {
    header: 'Resource IDs',
    value: row => Object.entries(row.finding.__affectedResources || {})
      .sort(([a], [b]) => a.localeCompare(b))
      .flatMap(([region, ids]) => (Array.isArray(ids) ? ids : [ids]).map(id => `${region}:${resourceText(id)}`))
      .join('; ')
  }
];

const PAGE_SIZES = [10, 20, 50, 100];
const DEFAULT_PREFERENCES = {
  pageSize: 20,
  wrapLines: true,
  stripedRows: false,
  contentDisplay: [
    { id: 'severity', visible: true },
    { id: 'check', visible: true },
    { id: 'title', visible: true },
    { id: 'pillar', visible: true },
    { id: 'resources', visible: true },
    { id: 'quickWin', visible: true },
    { id: 'cliFix', visible: true },
    { id: 'regions', visible: false }
  ]
};

const PREFERENCES_KEY = 'ssv2-service-table-preferences';

/**
 * The saved table preferences, checked field by field against the defaults,
 * so a stale or hand-edited value never breaks the table.
 */
export const loadPreferences = () => {
  try {
    const saved = JSON.parse(window.localStorage.getItem(PREFERENCES_KEY) || 'null');
    if (!saved || typeof saved !== 'object') return DEFAULT_PREFERENCES;
    const ids = DEFAULT_PREFERENCES.contentDisplay.map(item => item.id);
    const display = Array.isArray(saved.contentDisplay)
      && saved.contentDisplay.length === ids.length
      && saved.contentDisplay.every(item => item && ids.includes(item.id) && typeof item.visible === 'boolean')
      && new Set(saved.contentDisplay.map(item => item.id)).size === ids.length
      ? saved.contentDisplay.map(({ id, visible }) => ({ id, visible }))
      : DEFAULT_PREFERENCES.contentDisplay;
    return {
      pageSize: PAGE_SIZES.includes(saved.pageSize) ? saved.pageSize : DEFAULT_PREFERENCES.pageSize,
      wrapLines: typeof saved.wrapLines === 'boolean' ? saved.wrapLines : DEFAULT_PREFERENCES.wrapLines,
      stripedRows: typeof saved.stripedRows === 'boolean' ? saved.stripedRows : DEFAULT_PREFERENCES.stripedRows,
      contentDisplay: display
    };
  } catch {
    // No storage (some file:// pages) or bad JSON: use the defaults.
    return DEFAULT_PREFERENCES;
  }
};

const savePreferences = (preferences) => {
  try {
    window.localStorage.setItem(PREFERENCES_KEY, JSON.stringify(preferences));
  } catch {
    // Not saved; the preferences still apply until the page closes.
  }
};

/**
 * The failed checks of one service as a Cloudscape table: property filter,
 * sort (High first by default), pages, preferences and CSV export. Selecting
 * a row, or its check name, calls `onSelect` with the finding.
 */
const ServiceFindingsTable = ({ serviceName, findings, selected, onSelect, empty }) => {
  const [preferences, setPreferences] = useState(loadPreferences);
  const rows = useMemo(() => toRows(findings), [findings]);
  const columns = useMemo(() => COLUMNS(row => onSelect(row.finding)), [onSelect]);

  const filteringOptions = useMemo(() => ['severity', 'ruleName', 'pillar', 'quickWin', 'cliFix']
    .flatMap(key => [...new Set(rows.map(row => row[key]).filter(Boolean))]
      .map(value => ({ propertyKey: key, value }))), [rows]);

  const {
    items,
    allPageItems,
    filteredItemsCount,
    collectionProps,
    propertyFilterProps,
    paginationProps,
    actions
  } = useCollection(rows, {
    propertyFiltering: {
      filteringProperties: FILTERING_PROPERTIES,
      empty,
      noMatch: (
        <EmptyState
          title="No matching failed checks"
          description="No failed check matches your filter."
          icon="search"
          action={<Button onClick={() => actions.setPropertyFiltering(EMPTY_QUERY)}>Clear filters</Button>}
        />
      )
    },
    sorting: { defaultState: { sortingColumn: columns[0], isDescending: true } },
    pagination: { pageSize: preferences.pageSize }
  });

  const selectedRow = selected ? rows.find(row => row.ruleName === selected.ruleName) : null;
  const count = filteredItemsCount ?? rows.length;

  const exportCsv = () => downloadCsv(
    `${String(serviceName).toLowerCase()}-failed-checks.csv`,
    toCsv(CSV_COLUMNS, allPageItems)
  );

  return (
    <Table
      {...collectionProps}
      variant="container"
      items={items}
      columnDefinitions={columns}
      columnDisplay={preferences.contentDisplay}
      wrapLines={preferences.wrapLines}
      stripedRows={preferences.stripedRows}
      trackBy="ruleName"
      selectionType="single"
      selectedItems={selectedRow ? [selectedRow] : []}
      onSelectionChange={({ detail }) => onSelect(detail.selectedItems[0]?.finding || null)}
      onRowClick={({ detail }) => onSelect(detail.item.finding)}
      ariaLabels={{
        tableLabel: 'Failed checks',
        selectionGroupLabel: 'Failed check selection',
        itemSelectionLabel: (_, row) => `Show details of ${row.ruleName}`
      }}
      header={
        <Header
          variant="h2"
          counter={propertyFilterProps.query.tokens.length > 0 ? `(${count}/${rows.length})` : `(${rows.length})`}
          description="Select a check to see its resources, fix and links."
          actions={
            <Button iconName="download" onClick={exportCsv} disabled={count === 0}>
              Export CSV
            </Button>
          }
        >
          Failed checks
        </Header>
      }
      filter={
        <PropertyFilter
          {...propertyFilterProps}
          filteringOptions={filteringOptions}
          filteringPlaceholder="Filter failed checks"
          filteringAriaLabel="Filter failed checks"
          countText={`${count} ${count === 1 ? 'match' : 'matches'}`}
          expandToViewport
        />
      }
      pagination={<Pagination {...paginationProps} />}
      preferences={
        <CollectionPreferences
          title="Preferences"
          confirmLabel="Confirm"
          cancelLabel="Cancel"
          preferences={preferences}
          onConfirm={({ detail }) => {
            const next = { ...preferences, ...detail };
            setPreferences(next);
            savePreferences(next);
          }}
          pageSizePreference={{
            title: 'Page size',
            options: PAGE_SIZES.map(value => ({ value, label: `${value} checks` }))
          }}
          wrapLinesPreference={{ label: 'Wrap lines', description: 'Show long titles on more than one line' }}
          stripedRowsPreference={{ label: 'Striped rows' }}
          contentDisplayPreference={{
            title: 'Columns',
            options: columns.map(column => ({
              id: column.id,
              label: column.header,
              alwaysVisible: column.id === 'severity' || column.id === 'check'
            }))
          }}
        />
      }
    />
  );
};

export default ServiceFindingsTable;
