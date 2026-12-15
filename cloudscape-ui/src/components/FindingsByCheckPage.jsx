import React, { useState, useMemo } from 'react';
import Container from '@cloudscape-design/components/container';
import Header from '@cloudscape-design/components/header';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import Box from '@cloudscape-design/components/box';
import PropertyFilter from '@cloudscape-design/components/property-filter';
import Pagination from '@cloudscape-design/components/pagination';
import CollectionPreferences from '@cloudscape-design/components/collection-preferences';
import Badge from '@cloudscape-design/components/badge';
import Button from '@cloudscape-design/components/button';
import Link from '@cloudscape-design/components/link';

import { getSeverityColor } from './FindingsPage';
import { findCheckSummary } from '../utils/formatters';

const SEVERITY_ORDER = { High: 4, Medium: 3, Low: 2, Informational: 1 };

/**
 * Group the Findings page's active rows (one per flagged resource) into one
 * row per service + check, counting the resources.
 *
 * Uses data.customPage_findings.findings, the same rows the Findings page
 * 'active' tab shows, so suppressed rows are never counted.
 *
 * @param {Object} data - Full report data
 * @returns {Array<Object>} { id, service, Check, shortDesc, Severity, count }
 */
export const groupFindingsByCheck = (data) => {
  const rows = data?.customPage_findings?.findings || [];
  const groups = new Map();

  rows.forEach(row => {
    if (!row || !row.Check) return;
    const id = `${row.service}::${row.Check}`;
    const group = groups.get(id);
    if (group) {
      group.count += 1;
      return;
    }
    groups.set(id, {
      id,
      service: row.service || '',
      Check: row.Check,
      shortDesc: findCheckSummary(data, row)?.shortDesc || '',
      Severity: row.Severity || '',
      count: 1
    });
  });

  return [...groups.values()];
};

/**
 * Link to the Findings page prefiltered to one check.
 * HashRouter route: #/page/findings, read by FindingsPage via useSearchParams.
 * @param {Object} item - Grouped row with service and Check
 * @returns {string} e.g. "#/page/findings?service=EC2&check=EBSEncrypted"
 */
export const findingsLinkFor = (item) => {
  const params = new URLSearchParams();
  if (item.service) params.set('service', item.service);
  params.set('check', item.Check);
  return `#/page/findings?${params.toString()}`;
};

const matchesToken = (item, token) => {
  const itemValue = (item[token.propertyKey] ?? '').toString().toLowerCase();
  const tokenValue = (token.value ?? '').toString().toLowerCase();

  switch (token.operator) {
    case ':':
      return itemValue.includes(tokenValue);
    case '!:':
      return !itemValue.includes(tokenValue);
    case '=':
      return itemValue === tokenValue;
    case '!=':
      return itemValue !== tokenValue;
    default:
      return true;
  }
};

/**
 * Apply a PropertyFilter query to grouped rows.
 * @param {Array<Object>} items - Rows from groupFindingsByCheck
 * @param {Object} query - { tokens, operation } from PropertyFilter
 * @returns {Array<Object>} Matching rows
 */
export const filterGroupedItems = (items, query) => {
  const { tokens = [], operation = 'and' } = query || {};
  if (tokens.length === 0) return items;
  return items.filter(item => (
    operation === 'or'
      ? tokens.some(token => matchesToken(item, token))
      : tokens.every(token => matchesToken(item, token))
  ));
};

const filteringProperties = [
  { key: 'service', propertyLabel: 'Service', groupValuesLabel: 'Service values', operators: [':', '!:', '=', '!='] },
  { key: 'Check', propertyLabel: 'Check', groupValuesLabel: 'Check values', operators: [':', '!:', '=', '!='] },
  { key: 'shortDesc', propertyLabel: 'Description', groupValuesLabel: 'Description values', operators: [':', '!:'] },
  { key: 'Severity', propertyLabel: 'Severity', groupValuesLabel: 'Severity values', operators: [':', '!:', '=', '!='] }
];

/**
 * FindingsByCheckPage component
 * One row per check, with the number of active resources it flagged.
 */
const FindingsByCheckPage = ({ data }) => {
  const [currentPageIndex, setCurrentPageIndex] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [sortingColumn, setSortingColumn] = useState({ sortingField: 'count' });
  const [isDescending, setIsDescending] = useState(true);
  const [propertyFilterQuery, setPropertyFilterQuery] = useState({ tokens: [], operation: 'and' });

  const groupedItems = useMemo(() => groupFindingsByCheck(data), [data]);

  const filteringOptions = useMemo(() => {
    const options = [];
    ['service', 'Check', 'Severity'].forEach(key => {
      [...new Set(groupedItems.map(item => item[key]).filter(Boolean))]
        .forEach(value => options.push({ propertyKey: key, value }));
    });
    return options;
  }, [groupedItems]);

  const filteredItems = useMemo(
    () => filterGroupedItems(groupedItems, propertyFilterQuery),
    [groupedItems, propertyFilterQuery]
  );

  const sortedItems = useMemo(() => {
    const field = sortingColumn.sortingField;
    if (!field) return filteredItems;
    const direction = isDescending ? -1 : 1;

    return [...filteredItems].sort((a, b) => {
      let comparison;
      if (field === 'count') {
        comparison = a.count - b.count;
      } else if (field === 'Severity') {
        comparison = (SEVERITY_ORDER[a.Severity] || 0) - (SEVERITY_ORDER[b.Severity] || 0);
      } else {
        comparison = (a[field] || '').toString().localeCompare((b[field] || '').toString());
      }
      // Stable tie-break on the check name so equal counts keep a fixed order.
      return direction * comparison || a.Check.localeCompare(b.Check);
    });
  }, [filteredItems, sortingColumn, isDescending]);

  const paginatedItems = useMemo(() => {
    const startIndex = (currentPageIndex - 1) * pageSize;
    return sortedItems.slice(startIndex, startIndex + pageSize);
  }, [sortedItems, currentPageIndex, pageSize]);

  const totalResources = groupedItems.reduce((sum, item) => sum + item.count, 0);

  const columnDefinitions = [
    {
      id: 'service',
      header: 'Service',
      cell: item => item.service || '-',
      sortingField: 'service',
      width: 120
    },
    {
      id: 'check',
      header: 'Check',
      cell: item => (
        <div>
          <Link
            href={findingsLinkFor(item)}
            target="_blank"
            rel="noopener noreferrer"
            ariaLabel={`Open findings for ${item.Check} in a new tab`}
          >
            {item.Check}
          </Link>
          {item.shortDesc && (
            <Box fontSize="body-s" color="text-body-secondary">
              {item.shortDesc}
            </Box>
          )}
        </div>
      ),
      sortingField: 'Check'
    },
    {
      id: 'severity',
      header: 'Severity',
      cell: item => (
        <Badge color={getSeverityColor(item.Severity)}>
          {item.Severity || '-'}
        </Badge>
      ),
      sortingField: 'Severity',
      width: 140
    },
    {
      id: 'count',
      header: 'Count',
      cell: item => item.count,
      sortingField: 'count',
      width: 110
    }
  ];

  return (
    <SpaceBetween size="l">
      <Container
        header={
          <Header
            variant="h1"
            description="Active findings grouped by check. Open a check to see its resources."
          >
            Findings by Check
          </Header>
        }
      >
        <Box variant="p">
          Checks flagged: <strong>{groupedItems.length}</strong> |
          Flagged resources: <strong>{totalResources}</strong>
        </Box>
      </Container>

      <Table
        columnDefinitions={columnDefinitions}
        items={paginatedItems}
        trackBy="id"
        sortingColumn={sortingColumn}
        sortingDescending={isDescending}
        onSortingChange={({ detail }) => {
          setSortingColumn(detail.sortingColumn);
          setIsDescending(detail.isDescending);
        }}
        header={
          <Header counter={`(${filteredItems.length})`}>
            Checks
          </Header>
        }
        filter={
          <PropertyFilter
            query={propertyFilterQuery}
            onChange={({ detail }) => {
              setPropertyFilterQuery(detail);
              setCurrentPageIndex(1);
            }}
            filteringProperties={filteringProperties}
            filteringOptions={filteringOptions}
            filteringPlaceholder="Filter checks"
            filteringAriaLabel="Filter checks"
            customControl={
              propertyFilterQuery.tokens.length > 0 && (
                <Button
                  onClick={() => {
                    setPropertyFilterQuery({ tokens: [], operation: 'and' });
                    setCurrentPageIndex(1);
                  }}
                  variant="normal"
                  ariaLabel="Clear all filters"
                >
                  ✕ Clear filters
                </Button>
              )
            }
          />
        }
        pagination={
          <Pagination
            currentPageIndex={currentPageIndex}
            pagesCount={Math.max(1, Math.ceil(filteredItems.length / pageSize))}
            onChange={({ detail }) => setCurrentPageIndex(detail.currentPageIndex)}
            ariaLabels={{
              nextPageLabel: 'Next page',
              previousPageLabel: 'Previous page',
              pageLabel: pageNumber => `Page ${pageNumber}`
            }}
          />
        }
        preferences={
          <CollectionPreferences
            title="Preferences"
            confirmLabel="Confirm"
            cancelLabel="Cancel"
            preferences={{ pageSize }}
            pageSizePreference={{
              title: 'Page size',
              options: [
                { value: 10, label: '10 checks' },
                { value: 20, label: '20 checks' },
                { value: 50, label: '50 checks' },
                { value: 100, label: '100 checks' }
              ]
            }}
            onConfirm={({ detail }) => {
              setPageSize(detail.pageSize);
              setCurrentPageIndex(1);
            }}
          />
        }
        empty={
          <Box textAlign="center" color="inherit">
            <b>No checks</b>
            <Box padding={{ bottom: 's' }} variant="p" color="inherit">
              No active findings match the current filters.
            </Box>
          </Box>
        }
        variant="full-page"
        stickyHeader={true}
      />
    </SpaceBetween>
  );
};

export default FindingsByCheckPage;
