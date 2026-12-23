import React from 'react';
import { useParams } from 'react-router';
import Container from '@cloudscape-design/components/container';
import Header from '@cloudscape-design/components/header';
import Box from '@cloudscape-design/components/box';
import Alert from '@cloudscape-design/components/alert';
import Table from '@cloudscape-design/components/table';
import SpaceBetween from '@cloudscape-design/components/space-between';
import FindingsPage from './FindingsPage';
import TrustedAdvisorPage from './TrustedAdvisorPage';
import CostOptimizationPage from './CostOptimizationPage';
import ModernizePage from './ModernizePage';

/**
 * CustomPage component
 * Displays custom pages like Findings, Modernize, TA
 */
const CustomPage = ({ data }) => {
  const { pageName } = useParams();
  
  if (!data || !pageName) {
    return (
      <Container>
        <Alert type="error">
          Invalid page data
        </Alert>
      </Container>
    );
  }
  
  // Format page title
  const pageTitle = pageName === 'ta' ? 'Trusted Advisor' :
                   pageName === 'coh' ? 'Cost Optimization Hub' :
                   pageName.charAt(0).toUpperCase() + pageName.slice(1);
  
  // Handle TA page separately (loads from ta.json)
  if (pageName === 'ta') {
    return <TrustedAdvisorPage />;
  }
  
  // Handle Cost Optimization Hub page
  if (pageName === 'coh') {
    return <CostOptimizationPage data={data} />;
  }
  
  // Handle Modernize page (built from the findings in api-full.json)
  if (pageName === 'modernize') {
    return <ModernizePage data={data} />;
  }
  
  // Handle Findings page (uses data from api-full.json)
  if (pageName === 'findings') {
    return <FindingsPage data={data} />;
  }
  
  // For other pages, check if data exists
  const pageKey = `customPage_${pageName}`;
  const pageData = data[pageKey];
  
  if (!pageData) {
    return (
      <Container>
        <Alert type="warning">
          Page "{pageName}" not found in report data
        </Alert>
      </Container>
    );
  }
  
  // Default rendering for unknown page types
  return (
    <Container header={<Header variant="h1">{pageTitle}</Header>}>
      <Box variant="p">
        Custom page data available. Specific rendering not yet implemented.
      </Box>
      <Box variant="code">
        <pre>{JSON.stringify(pageData, null, 2)}</pre>
      </Box>
    </Container>
  );
};



/**
 * Render Trusted Advisor page
 */
const renderTAPage = (pageData, pageTitle) => {
  const ec2Data = pageData.ec2instance || {};
  const instances = ec2Data.items || [];
  
  return (
    <SpaceBetween size="l">
      <Container header={<Header variant="h1">{pageTitle}</Header>}>
        <Box variant="p">
          Trusted Advisor recommendations for EC2 instances: {ec2Data.total || 0}
        </Box>
      </Container>
      
      <Container header={<Header variant="h2">EC2 Recommendations</Header>}>
        <Table
          columnDefinitions={[
            {
              id: 'id',
              header: 'Instance ID',
              cell: item => item.id || '-'
            },
            {
              id: 'platform',
              header: 'Platform',
              cell: item => item.platform || '-'
            },
            {
              id: 'instanceType',
              header: 'Instance Type',
              cell: item => item.instanceType || '-'
            },
            {
              id: 'keyTags',
              header: 'Key Tags',
              cell: item => item.keyTags ? item.keyTags.join(', ') : '-'
            }
          ]}
          items={instances}
          loadingText="Loading recommendations"
          empty={
            <Box textAlign="center" color="inherit">
              <b>No recommendations</b>
              <Box padding={{ bottom: 's' }} variant="p" color="inherit">
                No Trusted Advisor recommendations to display.
              </Box>
            </Box>
          }
          sortingDisabled={false}
          variant="embedded"
        />
      </Container>
    </SpaceBetween>
  );
};

export default CustomPage;
