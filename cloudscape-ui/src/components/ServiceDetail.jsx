import React, { useState, useEffect, useMemo } from 'react';
import { useParams } from 'react-router';
import Container from '@cloudscape-design/components/container';
import Header from '@cloudscape-design/components/header';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Box from '@cloudscape-design/components/box';
import Badge from '@cloudscape-design/components/badge';
import ExpandableSection from '@cloudscape-design/components/expandable-section';
import Link from '@cloudscape-design/components/link';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import BarChart from '@cloudscape-design/components/bar-chart';
import PieChart from '@cloudscape-design/components/pie-chart';
import Select from '@cloudscape-design/components/select';
import TextFilter from '@cloudscape-design/components/text-filter';
import Grid from '@cloudscape-design/components/grid';
import Table from '@cloudscape-design/components/table';
import Button from '@cloudscape-design/components/button';
import Checkbox from '@cloudscape-design/components/checkbox';
import Alert from '@cloudscape-design/components/alert';
import Icon from '@cloudscape-design/components/icon';

import { 
  loadReportData,
  getServiceData, 
  getServiceFindings 
} from '../utils/dataLoader';
import {
  formatServiceName,
  countAffectedResources,
  countRemediableFindings,
  getImpactTags,
  parseLinks
} from '../utils/formatters';
import { renderHtml } from '../utils/htmlDecoder';
import { SEVERITY, SEVERITY_CODES, getSeverity, compareSeverity } from '../utils/severity';
import RemediationSection from './RemediationSection';
import EmptyState from './EmptyState';
import SeverityBadge from './SeverityBadge';

// Impact indicators: `text` is shown on the pill, `label` is the tooltip,
// `hint` is the legend line.
const IMPACT = {
  quickWin: { icon: 'thumbs-up', text: 'Quick win', label: 'Quick Win', color: 'green', hint: 'No downtime, cost, or testing required' },
  cliFix: { icon: 'command-prompt', text: 'CLI fix', label: 'A single AWS CLI command can fix this finding', color: 'green' },
  downtime: { icon: 'status-stopped', text: 'Downtime', label: 'Downtime Required', color: 'red', hint: 'Requires service downtime' },
  cost: { icon: 'arrow-up', text: 'Extra cost', label: 'Additional Cost', color: 'orange', hint: 'Additional costs incurred' },
  savings: { icon: 'arrow-down', text: 'Saves cost', label: 'Cost Savings', color: 'green', hint: 'Potential cost savings' },
  testing: { icon: 'bug', text: 'Test', label: 'Testing Required', color: 'blue', hint: 'Testing required' },
  performance: { icon: 'status-in-progress', text: 'Performance', label: 'Performance Impact', color: 'purple', hint: 'Performance impact' }
};

// One impact pill: an SVG icon plus a word. Icons, not emoji, so nothing
// renders as an empty box when the viewer has no emoji font.
const IMPACT_COLORS = {
  red: { backgroundColor: '#f8d7da', color: '#721c24' },
  orange: { backgroundColor: '#fff3cd', color: '#856404' },
  green: { backgroundColor: '#d4edda', color: '#155724' },
  blue: { backgroundColor: '#cce5ff', color: '#004085' },
  purple: { backgroundColor: '#e2d9f3', color: '#5a2d82' }
};

const ImpactPill = ({ icon, text, color, label, title, size = '11px' }) => (
  <span
    title={title || label || text}
    style={{
      ...(IMPACT_COLORS[color] || IMPACT_COLORS.purple),
      display: 'inline-flex',
      alignItems: 'center',
      gap: '4px',
      padding: '2px 6px',
      borderRadius: '4px',
      fontSize: size,
      fontWeight: 600,
      marginRight: '4px',
      whiteSpace: 'nowrap'
    }}
  >
    <span aria-hidden="true" style={{ display: 'inline-flex' }}>
      <Icon name={icon} size="small" />
    </span>
    {text}
  </span>
);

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

/**
 * ServiceDetail component - shows detailed findings for a specific service
 */
const ServiceDetail = () => {
  const { serviceName } = useParams();
  const [reportData, setReportData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [searchText, setSearchText] = useState('');
  const [severityFilter, setSeverityFilter] = useState({ label: 'All Severities', value: 'all' });
  const [categoryFilter, setCategoryFilter] = useState({ label: 'All Categories', value: 'all' });
  const [showQuickWins, setShowQuickWins] = useState(false);
  const [expandedFindings, setExpandedFindings] = useState(new Set());

  // Expand/Collapse All functions
  const expandAllFindings = () => {
    const allFindingIds = filteredFindings.map(finding => finding.ruleName);
    setExpandedFindings(new Set(allFindingIds));
  };

  const collapseAllFindings = () => {
    setExpandedFindings(new Set());
  };

  const toggleFinding = (findingId) => {
    const newExpanded = new Set(expandedFindings);
    if (newExpanded.has(findingId)) {
      newExpanded.delete(findingId);
    } else {
      newExpanded.add(findingId);
    }
    setExpandedFindings(newExpanded);
  };

  // Quick Win logic (formerly low-hanging fruit)
  const isQuickWin = (finding) => {
    return finding.downtime === 0 && 
           finding.additionalCost === 0 && 
           finding.needFullTest === 0;
  };

  // Impact indicators helper
  const getImpactIndicators = (finding) => {
    const indicators = [];
    
    if (finding.downtime !== 0) {
      indicators.push({ ...IMPACT.downtime, type: 'downtime' });
    }
    
    if (finding.additionalCost === 1) {
      indicators.push({ ...IMPACT.cost, type: 'cost' });
    } else if (finding.additionalCost === -1) {
      indicators.push({ ...IMPACT.savings, type: 'savings' });
    }
    
    if (finding.needFullTest !== 0) {
      indicators.push(finding.needFullTest === 1
        ? { ...IMPACT.testing, type: 'testing' }
        : { ...IMPACT.testing, type: 'testing', text: 'Maybe test', label: 'Testing Maybe Required' });
    }
    
    if (finding.slowness !== 0) {
      indicators.push({ ...IMPACT.performance, type: 'performance' });
    }
    
    return indicators;
  };
  
  // Load report data
  useEffect(() => {
    const loadData = async () => {
      try {
        const data = await loadReportData();
        setReportData(data);
      } catch (error) {
        console.error('Failed to load report data:', error);
      } finally {
        setLoading(false);
      }
    };
    
    loadData();
  }, []);
  
  // Get service data
  const serviceData = useMemo(() => {
    return reportData ? getServiceData(reportData, serviceName) : null;
  }, [reportData, serviceName]);
  
  const findings = useMemo(() => {
    return serviceData ? getServiceFindings(serviceData) : [];
  }, [serviceData]);
  
  // Helper functions (defined before useMemo hooks that use them)
  // Card edge colour from the shared severity map; the word is in the header.
  const getSeverityCardStyle = (criticality) => ({
    backgroundColor: getSeverity(criticality).chart,
    color: '#16191f',
    headerTextColor: '#16191f'
  });
  
  const getCategoryStyle = (category) => {
    const styles = {
      'S': { backgroundColor: '#d13212', color: 'white', label: 'Security' },
      'R': { backgroundColor: '#f012be', color: 'white', label: 'Reliability' },
      'C': { backgroundColor: '#0073bb', color: 'white', label: 'Cost Ops' },
      'P': { backgroundColor: '#1d8102', color: 'white', label: 'Performance' },
      'O': { backgroundColor: '#ff851b', color: 'white', label: 'Ops Excellence' }
    };
    return styles[category] || { backgroundColor: '#545b64', color: 'white', label: category };
  };
  
  // Calculate metrics
  const metrics = useMemo(() => {
    if (!serviceData) return null;
    
    const stats = serviceData.stats || {};
    const totalFindings = findings.length;
    const quickWinCount = findings.filter(finding => isQuickWin(finding)).length;
    
    const formatTime = (seconds) => {
      if (!seconds || seconds === 0) return '0s';
      return `${Math.round(parseFloat(seconds))}s`;
    };
    
    return {
      resources: stats.resources || 0,
      totalFindings,
      rulesExecuted: stats.rules || 0,
      // Checks that flagged something: one summary key per check.
      // api-full.json has no stats.checksCount, so reading it always gave 0.
      uniqueRules: Object.keys(serviceData.summary || {}).length,
      high: findings.filter(finding => finding.criticality === 'H').length,
      suppressed: stats.suppressed || 0,
      timespent: formatTime(stats.timespent),
      quickWins: quickWinCount,
      remediable: countRemediableFindings(findings)
    };
  }, [serviceData, findings]);
  
  // Filter and sort findings
  const filteredFindings = useMemo(() => {
    let filtered = [...findings];
    
    // Apply search filter
    if (searchText) {
      const search = searchText.toLowerCase();
      filtered = filtered.filter(finding => 
        finding.ruleName?.toLowerCase().includes(search) ||
        finding.shortDesc?.toLowerCase().includes(search) ||
        finding['^description']?.toLowerCase().includes(search)
      );
    }
    
    // Apply severity filter
    if (severityFilter.value !== 'all') {
      filtered = filtered.filter(finding => finding.criticality === severityFilter.value);
    }
    
    // Apply category filter
    if (categoryFilter.value !== 'all') {
      filtered = filtered.filter(finding => finding.__categoryMain === categoryFilter.value);
    }
    
    // Apply quick wins filter
    if (showQuickWins) {
      filtered = filtered.filter(finding => isQuickWin(finding));
    }
    
    return filtered;
  }, [findings, searchText, severityFilter, categoryFilter, showQuickWins]);
  
  const sortedFindings = useMemo(() => {
    return [...filteredFindings].sort((a, b) => compareSeverity(a.criticality, b.criticality));
  }, [filteredFindings]);
  
  // Chart data
  const chartData = useMemo(() => {
    if (!findings.length) return { severityChart: [], categoryChart: [] };
    
    // Group findings by region and severity for stacked bar chart
    const regionSeverityData = {};
    const categoryCounts = {};
    
    findings.forEach(finding => {
      // Extract regions from affected resources
      const affectedResources = finding.__affectedResources || {};
      const regions = Object.keys(affectedResources);
      
      // If no regions in affected resources, try to get from finding data
      if (regions.length === 0) {
        // Fallback: use a default region or extract from other fields
        regions.push('Global');
      }
      
      regions.forEach(region => {
        if (!regionSeverityData[region]) {
          regionSeverityData[region] = { 'H': 0, 'M': 0, 'L': 0, 'I': 0 };
        }
        
        // Count by severity for this region
        if (regionSeverityData[region].hasOwnProperty(finding.criticality)) {
          regionSeverityData[region][finding.criticality]++;
        }
      });
      
      // Count by category for pie chart
      const category = finding.__categoryMain;
      if (category) {
        categoryCounts[category] = (categoryCounts[category] || 0) + 1;
      }
    });
    
    // Create stacked bar chart data
    const regions = Object.keys(regionSeverityData).sort();
    const severityChart = regions.map(region => ({
      x: region,
      y: regionSeverityData[region]['H'] + regionSeverityData[region]['M'] + 
          regionSeverityData[region]['L'] + regionSeverityData[region]['I']
    }));
    
    // Create series data for stacked bars
    const stackedSeries = SEVERITY_CODES.map(code => ({
      title: SEVERITY[code].label,
      type: 'bar',
      data: regions.map(region => ({ x: region, y: regionSeverityData[region][code] })),
      color: SEVERITY[code].chart
    })).filter(series => series.data.some(item => item.y > 0));
    
    const categoryChart = Object.entries(categoryCounts).map(([category, count]) => {
      const style = getCategoryStyle(category);
      return {
        title: style.label,
        value: count,
        color: style.backgroundColor
      };
    });
    
    // Calculate affected resources by severity
    const severityResources = { 'H': 0, 'M': 0, 'L': 0, 'I': 0 };
    findings.forEach(finding => {
      const severity = finding.criticality;
      if (severityResources.hasOwnProperty(severity)) {
        const resourceCount = countAffectedResources(finding.__affectedResources || {});
        severityResources[severity] += resourceCount;
      }
    });
    
    // Severity distribution table data
    const totalFindings = findings.length;
    const severityData = SEVERITY_CODES.map(code => ({
      code,
      severity: SEVERITY[code].label,
      count: Object.values(regionSeverityData).reduce((sum, region) => sum + region[code], 0),
      resources: severityResources[code],
      barColor: SEVERITY[code].chart
    })).map(item => ({
      ...item,
      percentage: totalFindings > 0 ? ((item.count / totalFindings) * 100).toFixed(1) : '0.0'
    })).filter(item => item.count > 0); // Only show severities that have findings
    
    return { 
      severityChart, 
      categoryChart, 
      stackedSeries,
      regions,
      severityTable: severityData
    };
  }, [findings]);
  

  
  const filtersActive = Boolean(searchText)
    || severityFilter.value !== 'all'
    || categoryFilter.value !== 'all'
    || showQuickWins;

  const clearFilters = () => {
    setSearchText('');
    setSeverityFilter({ label: 'All Severities', value: 'all' });
    setCategoryFilter({ label: 'All Categories', value: 'all' });
    setShowQuickWins(false);
  };

  // Filter options
  const severityOptions = [
    { label: 'All Severities', value: 'all' },
    ...SEVERITY_CODES.map(code => ({ label: SEVERITY[code].label, value: code }))
  ];
  
  const categoryOptions = useMemo(() => {
    const categories = new Set(findings.map(f => f.__categoryMain).filter(Boolean));
    const options = [{ label: 'All Categories', value: 'all' }];
    
    categories.forEach(category => {
      const style = getCategoryStyle(category);
      options.push({ label: style.label, value: category });
    });
    
    return options;
  }, [findings]);
  
  // Loading state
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
  
  // Service not found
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
  
  return (
    <SpaceBetween size="l">
      {/* Page Header */}
      <Header
        variant="h1"
        description={`Failed checks for ${formatServiceName(serviceName)}`}
      >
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
      
      {/* Charts Section - Expandable */}
      {findings.length > 0 && (
        <ExpandableSection
          headerText="Charts"
          variant="container"
          defaultExpanded={false}
          headerDescription="Visual breakdown of failed checks by severity and category"
        >
          <SpaceBetween size="l">
            {/* Full-width stacked bar chart for regions */}
            <div>
              <Box variant="h3" padding={{ bottom: 's' }}>Failed checks by Region and Severity</Box>
              <BarChart
                series={chartData.stackedSeries}
                xDomain={chartData.regions}
                yDomain={[0, Math.max(...chartData.severityChart.map(item => item.y), 1)]}
                xTitle="Region"
                yTitle="Count"
                height={400}
                stackedBars
                hideFilter
                legendTitle="Severity"
              />
            </div>
            
            {/* Second row: Pie chart + Top Rules */}
            <Grid
              gridDefinition={[
                { colspan: { default: 12, xs: 6 } },
                { colspan: { default: 12, xs: 6 } }
              ]}
            >
              <div>
                <Box variant="h3" padding={{ bottom: 's' }}>Failed checks by Category</Box>
                <PieChart
                  data={chartData.categoryChart}
                  detailPopoverContent={(datum) => [
                    { key: 'Category', value: datum.title },
                    { key: 'Failed checks', value: datum.value },
                    { key: 'Percentage', value: `${((datum.value / findings.length) * 100).toFixed(1)}%` }
                  ]}
                  segmentDescription={(datum) => `${datum.title}: ${datum.value} failed checks (${((datum.value / findings.length) * 100).toFixed(1)}%)`}
                  height={300}
                  hideFilter
                  hideLegend
                />
              </div>
              
              <div>
                <Box variant="h3" padding={{ bottom: 's' }}>Severity Distribution</Box>
                <Table
                  columnDefinitions={[
                    {
                      id: 'severity',
                      header: 'Severity',
                      cell: item => (
                        <SeverityBadge severity={item.code} />
                      ),
                      width: 150
                    },
                    {
                      id: 'count',
                      header: 'Failed checks',
                      cell: item => (
                        <Box fontSize="heading-s" fontWeight="bold">
                          {item.count}
                        </Box>
                      ),
                      width: 70
                    },
                    {
                      id: 'resources',
                      header: 'Affected resources',
                      cell: item => (
                        <Box fontSize="body-m" color="text-body-secondary">
                          {item.resources}
                        </Box>
                      ),
                      width: 80
                    },
                    {
                      id: 'percentage',
                      header: '%',
                      cell: item => (
                        <Box fontSize="body-m">
                          {item.percentage}%
                        </Box>
                      ),
                      width: 60
                    },
                    {
                      id: 'bar',
                      header: 'Distribution',
                      cell: item => (
                        <div style={{ width: '100%', backgroundColor: '#f2f3f3', borderRadius: '4px', height: '8px', position: 'relative' }}>
                          <div
                            style={{
                              width: `${item.percentage}%`,
                              backgroundColor: item.barColor,
                              height: '100%',
                              borderRadius: '4px',
                              transition: 'width 0.3s ease'
                            }}
                          />
                        </div>
                      )
                    }
                  ]}
                  items={chartData.severityTable}
                  variant="borderless"
                  wrapLines
                />
              </div>
            </Grid>
          </SpaceBetween>
        </ExpandableSection>
      )}
      
      {/* Findings Section */}
      <Container
        header={
          <Header 
            variant="h2" 
            counter={`(${sortedFindings.length})`}
            description="Filter and expand failed checks to view detailed information"
            actions={
              <SpaceBetween direction="horizontal" size="xs">
                <Button 
                  variant="normal" 
                  onClick={expandAllFindings}
                  disabled={sortedFindings.length === 0}
                >
                  Expand All
                </Button>
                <Button 
                  variant="normal" 
                  onClick={collapseAllFindings}
                  disabled={sortedFindings.length === 0}
                >
                  Collapse All
                </Button>
              </SpaceBetween>
            }
          >
            Failed checks
          </Header>
        }
      >
        {/* Filters */}
        <SpaceBetween size="m">
          <Grid
            gridDefinition={[
              { colspan: { default: 12, xs: 6 } },
              { colspan: { default: 12, xs: 3 } },
              { colspan: { default: 12, xs: 3 } }
            ]}
          >
            <TextFilter
              filteringText={searchText}
              filteringPlaceholder="Search failed checks..."
              filteringAriaLabel="Filter failed checks"
              onChange={({ detail }) => setSearchText(detail.filteringText)}
            />
            
            <Select
              selectedOption={severityFilter}
              onChange={({ detail }) => setSeverityFilter(detail.selectedOption)}
              options={severityOptions}
              placeholder="Filter by severity"
            />
            
            <Select
              selectedOption={categoryFilter}
              onChange={({ detail }) => setCategoryFilter(detail.selectedOption)}
              options={categoryOptions}
              placeholder="Filter by category"
            />
          </Grid>
          
          {/* Quick Wins Filter */}
          <Checkbox
            checked={showQuickWins}
            onChange={({ detail }) => setShowQuickWins(detail.checked)}
          >
            Show quick wins only ({metrics?.quickWins || 0} available)
          </Checkbox>
          
          {/* Impact Indicators Legend */}
          <Container
            header={
              <Header variant="h3">
                Impact Indicators Legend
              </Header>
            }
          >
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px 24px' }}>
              {['quickWin', 'downtime', 'cost', 'savings', 'testing', 'performance'].map(key => (
                <div key={key} style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                  <ImpactPill {...IMPACT[key]} size="12px" />
                  <Box variant="small">{IMPACT[key].hint}</Box>
                </div>
              ))}
            </div>
          </Container>
          
          {/* Findings List */}
          {sortedFindings.length === 0 ? (
            filtersActive ? (
              <EmptyState
                title="No matching failed checks"
                description="No failed check matches your search and filters."
                icon="search"
                action={<Button onClick={clearFilters}>Clear filters</Button>}
              />
            ) : (
              <NoFindingsState serviceName={serviceName} metrics={metrics} />
            )
          ) : (
            <ColumnLayout columns={2} variant="default" minColumnWidth={300}>
              {sortedFindings.map(finding => {
                const categoryStyle = getCategoryStyle(finding.__categoryMain);
                const severityStyle = getSeverityCardStyle(finding.criticality);
                const impactIndicators = getImpactIndicators(finding);
                const isLHF = isQuickWin(finding);
                
                return (
                  <div
                    key={finding.ruleName}
                    style={{
                      backgroundColor: severityStyle.backgroundColor,
                      borderRadius: '8px',
                      overflow: 'hidden'
                    }}
                  >
                    <style>
                      {`
                        .awsui_main_2qdw9_1rr34_243:not(#\\ ) {
                          display: block !important;
                        }
                      `}
                    </style>
                    <ExpandableSection
                      headerText={
                        <div style={{ 
                          display: 'flex', 
                          alignItems: 'center', 
                          justifyContent: 'space-between',
                          width: '100%',
                          margin: 0,
                          padding: 0
                        }}>
                          <div style={{ display: 'flex', alignItems: 'center', flexWrap: 'wrap', gap: '4px', flex: 1 }}>
                            <Badge color={getSeverity(finding.criticality).badge}>
                              {getSeverity(finding.criticality).label}
                            </Badge>
                            <span style={{ 
                              fontWeight: '500',
                              color: severityStyle.headerTextColor,
                              marginRight: '4px'
                            }}>
                              {finding.ruleName}
                            </span>
                            
                            {isLHF && <ImpactPill {...IMPACT.quickWin} size="10px" />}
                            
                            {/* Fix availability. Findings here render as
                                expandable cards rather than table rows, so this
                                sits in the header alongside Quick Win; the
                                Findings page carries the equivalent column. */}
                            {finding.remediation && <ImpactPill {...IMPACT.cliFix} size="10px" />}

                            {impactIndicators.map(indicator => (
                              <ImpactPill key={indicator.type} {...indicator} size="10px" />
                            ))}
                          </div>
                          
                          <span style={{
                            backgroundColor: categoryStyle.backgroundColor,
                            color: categoryStyle.color,
                            padding: '4px 8px',
                            borderRadius: '4px',
                            fontSize: '11px',
                            fontWeight: '500',
                            whiteSpace: 'nowrap',
                            flexShrink: 0
                          }}>
                            {categoryStyle.label}
                          </span>
                        </div>
                      }
                      variant="container"
                      expanded={expandedFindings.has(finding.ruleName)}
                      onChange={({ detail }) => {
                        if (detail.expanded) {
                          setExpandedFindings(prev => new Set([...prev, finding.ruleName]));
                        } else {
                          setExpandedFindings(prev => {
                            const newSet = new Set(prev);
                            newSet.delete(finding.ruleName);
                            return newSet;
                          });
                        }
                      }}
                    >
                    <div style={{ color: severityStyle.color }}>
                      <SpaceBetween size="m">
                        <div>
                          <Box variant="awsui-key-label" color={severityStyle.color}>Description</Box>
                          <Box variant="p" color={severityStyle.color}>
                            <div dangerouslySetInnerHTML={renderHtml(finding['^description'] || finding.shortDesc)} />
                          </Box>
                        </div>
                        
                        {finding.__affectedResources && Object.keys(finding.__affectedResources).length > 0 && (
                          <div>
                            <Box variant="awsui-key-label" color={severityStyle.color}>
                              Affected Resources ({countAffectedResources(finding.__affectedResources)})
                            </Box>
                            <SpaceBetween size="xs">
                              {Object.entries(finding.__affectedResources).map(([region, resources]) => (
                                <div key={region}>
                                  <Box variant="small" fontWeight="bold" color={severityStyle.color}>{region}</Box>
                                  <Box variant="small" color={severityStyle.color} style={{ opacity: 0.8 }}>
                                    {Array.isArray(resources) ? resources.join(', ') : resources}
                                  </Box>
                                </div>
                              ))}
                            </SpaceBetween>
                          </div>
                        )}
                        
                        <RemediationSection finding={finding} />

                        {finding.__links && finding.__links.length > 0 && (
                          <div>
                            <Box variant="awsui-key-label" color={severityStyle.color}>Documentation</Box>
                            <SpaceBetween size="xs">
                              {finding.__links.map((link, index) => {
                                // Parse HTML anchor tag to extract href and title
                                const parseLink = (htmlLink) => {
                                  const parser = new DOMParser();
                                  const doc = parser.parseFromString(htmlLink, 'text/html');
                                  const anchor = doc.querySelector('a');
                                  if (anchor) {
                                    const href = anchor.getAttribute('href');
                                    const title = anchor.textContent || anchor.innerText;
                                    
                                    // Extract domain from URL
                                    let domain = '';
                                    try {
                                      const url = new URL(href);
                                      domain = url.hostname;
                                      // Remove 'www.' prefix for cleaner display
                                      if (domain.startsWith('www.')) {
                                        domain = domain.substring(4);
                                      }
                                    } catch (e) {
                                      // If URL parsing fails, don't show domain
                                      domain = '';
                                    }
                                    
                                    return {
                                      href: href,
                                      title: domain ? `(${domain}) ${title}` : title
                                    };
                                  }
                                  // Fallback if not HTML anchor tag
                                  return {
                                    href: htmlLink,
                                    title: `Reference ${index + 1}`
                                  };
                                };
                                
                                const parsedLink = parseLink(link);
                                
                                return (
                                  <Link 
                                    key={index} 
                                    href={parsedLink.href} 
                                    external
                                    color={severityStyle.color}
                                  >
                                    {parsedLink.title}
                                  </Link>
                                );
                              })}
                            </SpaceBetween>
                          </div>
                        )}
                      </SpaceBetween>
                    </div>
                    </ExpandableSection>
                  </div>
                );
              })}
            </ColumnLayout>
          )}
        </SpaceBetween>
      </Container>
    </SpaceBetween>
  );
};

export default ServiceDetail;