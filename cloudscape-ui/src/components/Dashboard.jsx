import React, { useMemo } from 'react';
import { useNavigate } from 'react-router';
import { useCollection } from '@cloudscape-design/collection-hooks';
import Alert from '@cloudscape-design/components/alert';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import Header from '@cloudscape-design/components/header';
import Link from '@cloudscape-design/components/link';
import Pagination from '@cloudscape-design/components/pagination';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Table from '@cloudscape-design/components/table';
import TextFilter from '@cloudscape-design/components/text-filter';

import {
  calculateDashboardStats,
  getServiceStats,
  getCategoryStats
} from '../utils/dataLoader';
import {
  formatCategory,
  formatServiceName,
  getCategoryStyle,
  filterUserCategories
} from '../utils/formatters';
import { SEVERITY } from '../utils/severity';
import EmptyState from './EmptyState';
import CategoryCard from './CategoryCard';
import SeverityBadge from './SeverityBadge';
import ContentEnrichment from './ContentEnrichment';

const PILLAR_ORDER = ['S', 'R', 'C', 'P', 'O'];
const PAGE_SIZE = 12;

// Deep-link labels the findings table filters on.
const CATEGORY_NAMES = {
  S: 'Security',
  R: 'Reliability',
  C: 'Cost',
  P: 'Performance',
  O: 'Operation'
};

// A severity count cell: the count on the shared severity badge, or a dash.
const severityCell = (code, count) => (count > 0
  ? <SeverityBadge severity={code}>{count}</SeverityBadge>
  : <Box color="text-status-inactive">—</Box>);

const StatBlock = ({ label, value, color, description }) => (
  <div>
    <Box variant="awsui-key-label">{label}</Box>
    <Box fontSize="display-l" fontWeight="bold" color={color}>
      {value}
    </Box>
    {description && (
      <Box variant="small" color="text-body-secondary">{description}</Box>
    )}
  </div>
);

/**
 * Dashboard - the report landing page.
 *
 * Shows account-wide totals, a per-pillar breakdown, and every scanned service
 * ranked worst-first. Services are a sorted, filterable, paginated table rather
 * than a card grid: a full scan covers ~30 services, which as cards is several
 * screens of near-identical blocks in alphabetical order, burying the services
 * that actually need attention.
 */
const Dashboard = ({ data }) => {
  const navigate = useNavigate();

  const stats = useMemo(() => calculateDashboardStats(data), [data]);
  const serviceStats = useMemo(() => getServiceStats(data), [data]);
  const categoryStats = useMemo(() => getCategoryStats(data), [data]);
  const scanGroups = data?.__metadata?.scanGroups || [];

  // Worst-first, so the services needing attention are on the first page.
  const rankedServices = useMemo(() => {
    return [...serviceStats].sort((a, b) => {
      if (b.high !== a.high) return b.high - a.high;
      if (b.medium !== a.medium) return b.medium - a.medium;
      if (b.totalFindings !== a.totalFindings) return b.totalFindings - a.totalFindings;
      return a.serviceName.localeCompare(b.serviceName);
    });
  }, [serviceStats]);

  // Filter, sort and page in one place. No default sorting column: until the
  // reader picks one, rows keep the worst-first ranking above.
  const {
    items: pagedServices,
    filteredItemsCount,
    collectionProps,
    filterProps,
    paginationProps,
    actions
  } = useCollection(rankedServices, {
    filtering: {
      filteringFunction: (item, text) => {
        const needle = text.trim().toLowerCase();
        return !needle
          || item.serviceName.toLowerCase().includes(needle)
          || formatServiceName(item.serviceName).toLowerCase().includes(needle);
      }
    },
    sorting: {},
    pagination: { pageSize: PAGE_SIZE }
  });
  const filterText = filterProps.filteringText;
  const filteredCount = filteredItemsCount ?? rankedServices.length;

  // All five pillars always render, so a clean pillar reads as "clean" rather
  // than silently disappearing.
  const orderedCategories = useMemo(() => {
    return PILLAR_ORDER.map(code =>
      categoryStats.find(c => c.category === code) || {
        category: code,
        total: 0,
        high: 0,
        medium: 0,
        low: 0,
        informational: 0
      }
    );
  }, [categoryStats]);

  const handleServiceClick = (serviceName) => {
    navigate(`/service/${serviceName.toLowerCase()}`);
  };

  const handleCategoryClick = (category, severity = null) => {
    const params = new URLSearchParams();
    params.append('type', CATEGORY_NAMES[category] || category);

    if (severity) {
      params.append('severity', SEVERITY[severity]?.label || severity);
    }

    navigate(`/page/findings?${params.toString()}`);
  };

  const columnDefinitions = [
    {
      id: 'service',
      header: 'Service',
      cell: item => (
        <Link onFollow={() => handleServiceClick(item.serviceName)}>
          {formatServiceName(item.serviceName)}
        </Link>
      ),
      sortingField: 'serviceName',
      sortingComparator: (a, b) =>
        formatServiceName(a.serviceName).localeCompare(formatServiceName(b.serviceName))
    },
    {
      id: 'total',
      header: 'Affected resources',
      cell: item => <Box fontWeight="bold">{item.totalFindings}</Box>,
      sortingField: 'totalFindings',
      width: 180
    },
    {
      id: 'high',
      header: 'High',
      cell: item => severityCell('H', item.high),
      sortingField: 'high',
      width: 110
    },
    {
      id: 'medium',
      header: 'Medium',
      cell: item => severityCell('M', item.medium),
      sortingField: 'medium',
      width: 120
    },
    {
      id: 'low',
      header: 'Low',
      cell: item => severityCell('L', item.low),
      sortingField: 'low',
      width: 110
    },
    {
      id: 'categories',
      header: 'Pillars',
      cell: item => (
        <SpaceBetween size="xxs" direction="horizontal">
          {filterUserCategories(item.categories).map(category => (
            <span
              key={category}
              onClick={() => handleCategoryClick(category)}
              role="button"
              tabIndex={0}
              onKeyDown={(event) => {
                if (event.key === 'Enter' || event.key === ' ') {
                  handleCategoryClick(category);
                }
              }}
              title={`View ${formatCategory(category)} findings`}
              style={{
                cursor: 'pointer',
                display: 'inline-block',
                padding: '2px 8px',
                borderRadius: '4px',
                fontSize: '12px',
                fontWeight: 500,
                ...getCategoryStyle(category)
              }}
            >
              {formatCategory(category)}
            </span>
          ))}
        </SpaceBetween>
      )
    }
  ];

  return (
    <SpaceBetween size="l">
      <Header variant="h1" description="AWS Well-Architected Assessment Report">
        Service Screener Dashboard
      </Header>

      {/* --scan-groups scans only some services; say so before any totals. */}
      {scanGroups.length > 0 && (
        <Alert type="info" header="Partial scan">
          Scanned service groups: <strong>{scanGroups.join(', ')}</strong>.
          Services outside these groups were not checked unless named in --services.
        </Alert>
      )}

      {/* Account-wide totals */}
      <Container header={<Header variant="h2">Assessment Summary</Header>}>
        <SpaceBetween size="m">
          <ColumnLayout columns={4} variant="text-grid">
            <StatBlock
              label="Affected resources"
              value={stats.totalFindings}
              description={`once per failed check, across ${stats.totalServices} ${stats.totalServices === 1 ? 'service' : 'services'}`}
            />
            <StatBlock label={<SeverityBadge severity="H" />} value={stats.highPriority} />
            <StatBlock label={<SeverityBadge severity="M" />} value={stats.mediumPriority} />
            <StatBlock label={<SeverityBadge severity="L" />} value={stats.lowPriority} />
          </ColumnLayout>

          <Box>
            <Button variant="primary" onClick={() => navigate('/risk-summary')}>
              What should I fix first?
            </Button>
          </Box>
        </SpaceBetween>
      </Container>

      {/* Well-Architected pillars, all five at equal weight */}
      <Container
        header={
          <Header
            variant="h2"
            description="Select a pillar or severity to open its affected resources"
          >
            Affected Resources by Pillar
          </Header>
        }
      >
        <ColumnLayout columns={5} variant="default" minColumnWidth={170}>
          {orderedCategories.map(category => (
            <CategoryCard
              key={category.category}
              category={category}
              onClick={handleCategoryClick}
            />
          ))}
        </ColumnLayout>
      </Container>

      <ContentEnrichment data={data} />

      {/* Services, ranked worst-first */}
      <Table
        {...collectionProps}
        variant="container"
        columnDefinitions={columnDefinitions}
        items={pagedServices}
        ariaLabels={{ tableLabel: 'Services' }}
        header={
          <Header
            variant="h2"
            counter={`(${filteredCount})`}
            description="Ranked by high-severity affected resources first. Select a column to sort."
          >
            Services
          </Header>
        }
        filter={
          rankedServices.length > PAGE_SIZE ? (
            <TextFilter
              {...filterProps}
              filteringPlaceholder="Find a service"
              filteringAriaLabel="Filter services"
              countText={`${filteredCount} ${filteredCount === 1 ? 'match' : 'matches'}`}
            />
          ) : undefined
        }
        pagination={
          filteredCount > PAGE_SIZE ? <Pagination {...paginationProps} /> : undefined
        }
        empty={
          filterText ? (
            <EmptyState
              title="No matching services"
              description="No service name matches your filter."
              icon="search"
              action={<Button onClick={() => actions.setFiltering('')}>Clear filter</Button>}
            />
          ) : (
            <EmptyState
              title="No services found"
              description="This report has no service results. Run Service Screener again with --services to choose what to scan."
              icon="search"
            />
          )
        }
        wrapLines
      />
    </SpaceBetween>
  );
};

export default Dashboard;
