import { useMemo } from 'react';
import { useCollection } from '@cloudscape-design/collection-hooks';
import Container from '@cloudscape-design/components/container';
import Header from '@cloudscape-design/components/header';
import SpaceBetween from '@cloudscape-design/components/space-between';
import Box from '@cloudscape-design/components/box';
import ColumnLayout from '@cloudscape-design/components/column-layout';
import Table from '@cloudscape-design/components/table';
import Link from '@cloudscape-design/components/link';
import ProgressBar from '@cloudscape-design/components/progress-bar';
import StatusIndicator from '@cloudscape-design/components/status-indicator';
import Popover from '@cloudscape-design/components/popover';
import BarChart from '@cloudscape-design/components/bar-chart';

import { getFrameworkData } from '../utils/dataLoader';
import { complianceLevel, frameworkLabel, NOT_ASSESSED_HELP } from '../utils/frameworks';

const CHART_COLOURS = { notAssessed: '#8d99a8', compliant: '#037f0c', needAttention: '#d91515' };

const NotAssessedInfo = () => (
  <Popover header="Not assessed" content={NOT_ASSESSED_HELP} dismissButton={false}>
    <Link variant="info">Info</Link>
  </Popover>
);

// Compliance rate as a word and colour by threshold, "-" when nothing was assessed.
const RateCell = ({ pct }) => {
  const lvl = complianceLevel(pct);
  return <StatusIndicator type={lvl.type}>{pct === null ? 'Not assessed' : `${pct}%`}</StatusIndicator>;
};

// Nulls (nothing assessed) sort below every rate.
const byPct = (a, b) => (a.pct ?? -1) - (b.pct ?? -1);

const FrameworkOverview = ({ data, frameworks = [] }) => {
  const frameworkStats = useMemo(() => frameworks.map(fwKey => {
    const key = fwKey.replace('framework_', '');
    const fw = getFrameworkData(data, key);
    const name = frameworkLabel(data, key);
    const [na = 0, compliant = 0, needAttention = 0] = fw?.summary?.mcn || [];
    const assessed = compliant + needAttention;
    return {
      key,
      name,
      fullname: fw?.metadata?.fullname || name,
      na, compliant, needAttention, assessed,
      total: na + compliant + needAttention,
      pct: assessed > 0 ? Math.round((compliant / assessed) * 100) : null
    };
  }).sort((a, b) => a.name.localeCompare(b.name)), [data, frameworks]);

  const { items, collectionProps } = useCollection(frameworkStats, {
    sorting: { defaultState: { sortingColumn: { sortingField: 'name' } } }
  });

  if (frameworks.length === 0) {
    return (
      <Container>
        <Box textAlign="center" padding={{ vertical: 'xxl' }}>
          <Box variant="h2">No frameworks</Box>
          <Box variant="p" color="text-status-inactive">No framework data found in this report.</Box>
        </Box>
      </Container>
    );
  }

  return (
    <SpaceBetween size="l">
      <Header
        variant="h1"
        description="Each rate counts only the controls of that framework that a check could assess. Frameworks share checks, so the rates are not added up."
      >
        Framework overview
      </Header>

      <Table
        {...collectionProps}
        variant="container"
        columnDefinitions={[
          {
            id: 'name',
            header: 'Framework',
            // Same href as the side navigation, so its active link matches.
            cell: item => <Link href={`#/framework/${item.key.toLowerCase()}`}>{item.name}</Link>,
            sortingField: 'name',
          },
          { id: 'fullname', header: 'Full name', cell: item => item.fullname, sortingField: 'fullname' },
          { id: 'pct', header: 'Compliance rate', cell: item => <RateCell pct={item.pct} />, sortingComparator: byPct },
          { id: 'compliant', header: 'Compliant', cell: item => item.compliant, sortingField: 'compliant' },
          { id: 'needAttention', header: 'Need attention', cell: item => item.needAttention, sortingField: 'needAttention' },
          { id: 'na', header: 'Not assessed', cell: item => item.na, sortingField: 'na' },
          { id: 'total', header: 'Total controls', cell: item => item.total, sortingField: 'total' },
        ]}
        items={items}
        header={
          <Header variant="h2" counter={`(${frameworkStats.length})`} info={<NotAssessedInfo />}>
            Frameworks
          </Header>
        }
        wrapLines
      />

      <Container
        header={
          <Header variant="h2" description="Share of assessed controls that are compliant (Not assessed left out)" info={<NotAssessedInfo />}>
            Compliance rate
          </Header>
        }
      >
        <ColumnLayout columns={2}>
          {frameworkStats.map(f => (f.pct === null ? (
            <Box key={f.key}>
              <Box variant="awsui-key-label">{f.name}</Box>
              <StatusIndicator type="stopped">Not assessed ({f.na} controls)</StatusIndicator>
            </Box>
          ) : (
            <ProgressBar
              key={f.key}
              value={f.pct}
              label={f.name}
              description={`${f.compliant} compliant, ${f.needAttention} need attention${f.na ? `, ${f.na} not assessed` : ''}`}
              additionalInfo={<RateCell pct={f.pct} />}
            />
          )))}
        </ColumnLayout>
      </Container>

      <Container header={<Header variant="h2">Framework comparison</Header>}>
        <BarChart
          series={[
            { title: 'Compliant', type: 'bar', data: frameworkStats.map(f => ({ x: f.name, y: f.compliant })), color: CHART_COLOURS.compliant },
            { title: 'Need attention', type: 'bar', data: frameworkStats.map(f => ({ x: f.name, y: f.needAttention })), color: CHART_COLOURS.needAttention },
            { title: 'Not assessed', type: 'bar', data: frameworkStats.map(f => ({ x: f.name, y: f.na })), color: CHART_COLOURS.notAssessed }
          ]}
          xDomain={frameworkStats.map(f => f.name)}
          yDomain={[0, Math.max(1, ...frameworkStats.map(f => f.total))]}
          xTitle="Framework"
          yTitle="Controls"
          ariaLabel="Framework compliance comparison"
          height={300}
          stackedBars
          hideFilter
        />
      </Container>
    </SpaceBetween>
  );
};

export default FrameworkOverview;
