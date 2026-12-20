import React, { useState, useEffect, useMemo, useCallback } from 'react';
import { useParams } from 'react-router';
import AppLayout from '@cloudscape-design/components/app-layout';
import Alert from '@cloudscape-design/components/alert';
import BarChart from '@cloudscape-design/components/bar-chart';
import Box from '@cloudscape-design/components/box';
import Button from '@cloudscape-design/components/button';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Container from '@cloudscape-design/components/container';
import ExpandableSection from '@cloudscape-design/components/expandable-section';
import Grid from '@cloudscape-design/components/grid';
import Header from '@cloudscape-design/components/header';
import PieChart from '@cloudscape-design/components/pie-chart';
import SpaceBetween from '@cloudscape-design/components/space-between';
import SplitPanel from '@cloudscape-design/components/split-panel';
import Table from '@cloudscape-design/components/table';
import { colorBackgroundCellShaded, borderRadiusBadge } from '@cloudscape-design/design-tokens';

import {
  loadReportData,
  getServiceData,
  getServiceFindings
} from '../utils/dataLoader';
import {
  formatCategory,
  formatServiceName,
  countAffectedResources,
  countRemediableFindings
} from '../utils/formatters';
import { SEVERITY, SEVERITY_CODES } from '../utils/severity';
import EmptyState from './EmptyState';
import SeverityBadge from './SeverityBadge';
import FindingDetail, { IMPACT, ImpactPill, isQuickWin } from './FindingDetail';
import ServiceFindingsTable from './ServiceFindingsTable';

// Empty findings list on an unfiltered service: say why and what to do next.
const NoFindingsState = ({ serviceName, metrics }) => {
  const name = formatServiceName(serviceName);
  if (!metrics || metrics.resources === 0) {
    return (
      <EmptyState
        title={`No ${name} resources found`}
        description={`The scan found no ${name} resources in the scanned regions, so no checks ran. If you use ${name} in other regions, run Service Screener again with those regions in --regions.`}
        icon="status-info"
      />
    );
  }
  return (
    <EmptyState
      title="No failed checks"
      description={`All ${metrics.rulesExecuted} checks passed on ${metrics.resources} ${name} ${metrics.resources === 1 ? 'resource' : 'resources'}. Nothing to fix here.`}
      icon="status-positive"
    />
  );
};

// One stat: a short label that does not wrap, the value, an optional note.
const StatValue = ({ label, value, color, description }) => (
  <div>
    <Box variant="awsui-key-label"><span style={{ whiteSpace: 'nowrap' }}>{label}</span></Box>
    <Box fontSize="display-l" fontWeight="bold" color={color}>{value}</Box>
    {description && <Box variant="small" color="text-body-secondary">{description}</Box>}
  </div>
);

const SPLIT_PANEL_I18N = {
  preferencesTitle: 'Split panel preferences',
  preferencesPositionLabel: 'Split panel position',
  preferencesPositionDescription: 'Choose the default split panel position for the service.',
  preferencesPositionSide: 'Side',
  preferencesPositionBottom: 'Bottom',
  preferencesConfirm: 'Confirm',
  preferencesCancel: 'Cancel',
  closeButtonAriaLabel: 'Close panel',
  openButtonAriaLabel: 'Open panel',
  resizeHandleAriaLabel: 'Resize split panel'
};

/**
 * ServiceDetail - the failed checks of one service.
 *
 * Stats, then the checks as a table; selecting a check opens its details in
 * a split panel. The split panel needs an AppLayout, so this page nests one
 * inside the app's own (navigation and tools hidden).
 */
const ServiceDetail = () => {
  const { serviceName } = useParams();
  const [reportData, setReportData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState(null);
  const [splitPanelOpen, setSplitPanelOpen] = useState(false);
  const [splitPanelPosition, setSplitPanelPosition] = useState('side');

  useEffect(() => {
    const loadData = async () => {
      try {
        setReportData(await loadReportData());
      } catch (error) {
        console.error('Failed to load report data:', error);
      } finally {
        setLoading(false);
      }
    };
    loadData();
  }, []);

  // A new service starts with nothing selected.
  useEffect(() => {
    setSelected(null);
    setSplitPanelOpen(false);
  }, [serviceName]);

  const serviceData = useMemo(
    () => (reportData ? getServiceData(reportData, serviceName) : null),
    [reportData, serviceName]
  );

  const findings = useMemo(() => (serviceData ? getServiceFindings(serviceData) : []), [serviceData]);

  const selectFinding = useCallback((finding) => {
    setSelected(finding);
    setSplitPanelOpen(Boolean(finding));
  }, []);

  const metrics = useMemo(() => {
    if (!serviceData) return null;
    const stats = serviceData.stats || {};
    const seconds = parseFloat(stats.timespent);
    return {
      resources: stats.resources || 0,
      totalFindings: findings.length,
      rulesExecuted: stats.rules || 0,
      // Checks that flagged something: one summary key per check.
      // api-full.json has no stats.checksCount, so reading it always gave 0.
      uniqueRules: Object.keys(serviceData.summary || {}).length,
      high: findings.filter(finding => finding.criticality === 'H').length,
      suppressed: stats.suppressed || 0,
      timespent: seconds ? `${Math.round(seconds)}s` : '0s',
      quickWins: findings.filter(isQuickWin).length,
      remediable: countRemediableFindings(findings)
    };
  }, [serviceData, findings]);

  const chartData = useMemo(() => {
    const regionSeverity = {};
    const categoryCounts = {};
    const severityResources = { H: 0, M: 0, L: 0, I: 0 };

    findings.forEach(finding => {
      const regions = Object.keys(finding.__affectedResources || {});
      (regions.length ? regions : ['Global']).forEach(region => {
        regionSeverity[region] = regionSeverity[region] || { H: 0, M: 0, L: 0, I: 0 };
        if (finding.criticality in regionSeverity[region]) regionSeverity[region][finding.criticality] += 1;
      });
      if (finding.__categoryMain) {
        categoryCounts[finding.__categoryMain] = (categoryCounts[finding.__categoryMain] || 0) + 1;
      }
      if (finding.criticality in severityResources) {
        severityResources[finding.criticality] += countAffectedResources(finding.__affectedResources || {});
      }
    });

    const regions = Object.keys(regionSeverity).sort();
    const maxPerRegion = Math.max(1, ...regions.map(region =>
      SEVERITY_CODES.reduce((sum, code) => sum + regionSeverity[region][code], 0)));

    const stackedSeries = SEVERITY_CODES.map(code => ({
      title: SEVERITY[code].label,
      type: 'bar',
      data: regions.map(region => ({ x: region, y: regionSeverity[region][code] })),
      color: SEVERITY[code].chart
    })).filter(series => series.data.some(item => item.y > 0));

    // No colour given: the chart picks theme-aware palette colours.
    const categoryChart = Object.entries(categoryCounts).map(([category, value]) => ({
      title: formatCategory(category),
      value
    }));

    const severityTable = SEVERITY_CODES.map(code => {
      const count = findings.filter(finding => finding.criticality === code).length;
      return {
        code,
        count,
        resources: severityResources[code],
        barColor: SEVERITY[code].chart,
        percentage: findings.length ? ((count / findings.length) * 100).toFixed(1) : '0.0'
      };
    }).filter(item => item.count > 0);

    return { regions, maxPerRegion, stackedSeries, categoryChart, severityTable };
  }, [findings]);

  if (loading) {
    return (
      <Box textAlign="center" padding={{ vertical: 'xxl' }}>
        <Box variant="h2" color="text-status-inactive">Loading...</Box>
        <Box variant="p" color="text-status-inactive">
          Loading service data for {formatServiceName(serviceName)}...
        </Box>
      </Box>
    );
  }

  if (!serviceData) {
    return (
      <EmptyState
        title={`${formatServiceName(serviceName)} is not in this report`}
        description={`This service was not scanned. Run Service Screener again with --services ${String(serviceName).toLowerCase()} to include it.`}
        icon="search"
        action={<Button href="#/">Back to dashboard</Button>}
      />
    );
  }

  const content = (
    <SpaceBetween size="l">
      <Header variant="h1" description={`Failed checks for ${formatServiceName(serviceName)}`}>
        {formatServiceName(serviceName)}
      </Header>

      {metrics.remediable > 0 && (
        <Alert type="warning" header="Remediation disclaimer">
          The AWS CLI commands shown are suggestions based on AWS best practices, generated
          from the check metadata rather than from your account's configuration. Review each
          command, test it in a non-production environment, and take a backup before applying
          it. Service Screener is not responsible for unintended impact from running them.
        </Alert>
      )}

      {/* Stats: five key values, so the row fits one line at 1280 px */}
      <Container
        header={
          <Header
            variant="h2"
            description={[
              `Scanned in ${metrics.timespent}`,
              metrics.suppressed > 0 ? `${metrics.suppressed} suppressed` : null
            ].filter(Boolean).join(' · ')}
          >
            Stats
          </Header>
        }
      >
        <ColumnLayout columns={5} variant="text-grid" minColumnWidth={120}>
          <StatValue label="Resources" value={metrics.resources} />
          <StatValue
            label="Failed checks"
            value={metrics.uniqueRules}
            description={`from ${metrics.rulesExecuted} rules run`}
          />
          <StatValue label={<SeverityBadge severity="H" />} value={metrics.high} />
          <StatValue label="Quick wins" value={metrics.quickWins} color="text-status-success" />
          <StatValue
            label="CLI fix"
            value={metrics.remediable}
            color="text-status-success"
            description={`of ${metrics.totalFindings} failed checks`}
          />
        </ColumnLayout>
      </Container>

      {/* key: a new service starts with no filter, sort or page left over */}
      <ServiceFindingsTable
        key={serviceName}
        serviceName={serviceName}
        findings={findings}
        selected={selected}
        onSelect={selectFinding}
        empty={<NoFindingsState serviceName={serviceName} metrics={metrics} />}
      />

      {findings.length > 0 && (
        <ExpandableSection
          headerText="Impact legend"
          variant="container"
          defaultExpanded={false}
          headerDescription="What the impact tags in the details panel mean"
        >
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px 24px' }}>
            {['quickWin', 'downtime', 'cost', 'savings', 'testing', 'performance'].map(key => (
              <div key={key} style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <ImpactPill {...IMPACT[key]} />
                <Box variant="small">{IMPACT[key].hint}</Box>
              </div>
            ))}
          </div>
        </ExpandableSection>
      )}

      {findings.length > 0 && (
        <ExpandableSection
          headerText="Charts"
          variant="container"
          defaultExpanded={false}
          headerDescription="Failed checks by region, severity and pillar"
        >
          <SpaceBetween size="l">
            <div>
              <Box variant="h3" padding={{ bottom: 's' }}>Failed checks by region and severity</Box>
              <BarChart
                series={chartData.stackedSeries}
                xDomain={chartData.regions}
                yDomain={[0, chartData.maxPerRegion]}
                xTitle="Region"
                yTitle="Failed checks"
                height={300}
                stackedBars
                hideFilter
                legendTitle="Severity"
              />
            </div>

            <Grid gridDefinition={[{ colspan: { default: 12, xs: 6 } }, { colspan: { default: 12, xs: 6 } }]}>
              <div>
                <Box variant="h3" padding={{ bottom: 's' }}>Failed checks by pillar</Box>
                <PieChart
                  data={chartData.categoryChart}
                  detailPopoverContent={(datum) => [
                    { key: 'Pillar', value: datum.title },
                    { key: 'Failed checks', value: datum.value },
                    { key: 'Percentage', value: `${((datum.value / findings.length) * 100).toFixed(1)}%` }
                  ]}
                  segmentDescription={(datum) => `${datum.title}: ${datum.value} failed checks`}
                  height={260}
                  hideFilter
                />
              </div>

              <div>
                <Box variant="h3" padding={{ bottom: 's' }}>Severity distribution</Box>
                <Table
                  variant="borderless"
                  items={chartData.severityTable}
                  columnDefinitions={[
                    { id: 'severity', header: 'Severity', cell: item => <SeverityBadge severity={item.code} />, width: 140 },
                    { id: 'count', header: 'Failed checks', cell: item => <Box fontWeight="bold">{item.count}</Box> },
                    { id: 'resources', header: 'Affected resources', cell: item => item.resources },
                    {
                      id: 'bar',
                      header: 'Share',
                      cell: item => (
                        <div
                          role="img"
                          aria-label={`${item.percentage}%`}
                          style={{ width: '100%', minWidth: 60, backgroundColor: colorBackgroundCellShaded, borderRadius: borderRadiusBadge, height: 8 }}
                        >
                          <div style={{ width: `${item.percentage}%`, backgroundColor: item.barColor, height: '100%', borderRadius: borderRadiusBadge }} />
                        </div>
                      )
                    }
                  ]}
                  wrapLines
                />
              </div>
            </Grid>
          </SpaceBetween>
        </ExpandableSection>
      )}
    </SpaceBetween>
  );

  return (
    <AppLayout
      // Without it the side panel is a full viewport tall below the top bar,
      // so its last links (page top) or its close button (page bottom) fall off screen.
      headerSelector="#ssv2-top-nav"
      navigationHide
      toolsHide
      disableContentPaddings
      content={content}
      splitPanelOpen={splitPanelOpen && Boolean(selected)}
      onSplitPanelToggle={({ detail }) => setSplitPanelOpen(detail.open)}
      splitPanelPreferences={{ position: splitPanelPosition }}
      onSplitPanelPreferencesChange={({ detail }) => setSplitPanelPosition(detail.position)}
      splitPanel={
        selected ? (
          <SplitPanel header={selected.ruleName} i18nStrings={SPLIT_PANEL_I18N}>
            <FindingDetail finding={selected} />
          </SplitPanel>
        ) : null
      }
    />
  );
};

export default ServiceDetail;
