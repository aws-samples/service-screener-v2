import React, { useState, useEffect } from 'react';
import { HashRouter, Routes, Route, useLocation } from 'react-router';
import AppLayout from '@cloudscape-design/components/app-layout';
import BreadcrumbGroup from '@cloudscape-design/components/breadcrumb-group';
import Alert from '@cloudscape-design/components/alert';
import Spinner from '@cloudscape-design/components/spinner';
import Box from '@cloudscape-design/components/box';
import '@cloudscape-design/global-styles/index.css';

import ServiceScreenerTopNav from './components/TopNavigation';
import ServiceScreenerSideNav from './components/SideNavigation';
import Dashboard from './components/Dashboard';
import RiskSummary from './components/RiskSummary';
import ServiceDetail from './components/ServiceDetail';
import FrameworkDetail from './components/FrameworkDetail';
import FrameworkOverview from './components/FrameworkOverview';
import CustomPage from './components/CustomPage';
import FindingsByCheckPage from './components/FindingsByCheckPage';
import GuardDutyDetail from './components/GuardDutyDetail';
import SuppressionModal from './components/SuppressionModal';
import SkipToContent from './components/SkipToContent';
import ErrorBoundary from './components/ErrorBoundary';

import { 
  loadReportData, 
  getAccountId, 
  discoverAccounts,
  switchAccount,
  getServices, 
  getFrameworks,
  getCustomPages,
  hasSuppressions
} from './utils/dataLoader';
import { formatServiceName } from './utils/formatters';
import { frameworkLabel } from './utils/frameworks';

const HOME = { text: 'Dashboard', href: '#/' };
const FRAMEWORKS = { text: 'Frameworks', href: '#/framework/overview' };

/**
 * Breadcrumb items for a route; null on pages that get none (Dashboard, custom pages).
 * @param {string} pathname - Router path, e.g. "/service/ec2"
 * @param {Object} data - Report data, for framework short names
 */
export const breadcrumbsFor = (pathname, data) => {
  const [, kind, name] = pathname.split('/');
  if (kind === 'service' && name) {
    return [HOME, { text: formatServiceName(name), href: `#/service/${name}` }];
  }
  if (kind === 'framework' && name === 'overview') {
    return [HOME, FRAMEWORKS];
  }
  if (kind === 'framework' && name) {
    return [HOME, FRAMEWORKS, { text: frameworkLabel(data, name), href: `#/framework/${name}` }];
  }
  return null;
};

// Cloudscape's mobile breakpoint: below it AppLayout shows navigation as an overlay.
const DESKTOP = '(min-width: 688px)';

/**
 * Side navigation open state. Open on desktop, closed on mobile, and opened
 * again when the window grows back to desktop width: left uncontrolled,
 * AppLayout closes it below the breakpoint and never reopens it.
 */
export const useDesktopNavigation = () => {
  const mq = typeof window !== 'undefined' && window.matchMedia ? window.matchMedia(DESKTOP) : null;
  const [open, setOpen] = useState(mq ? mq.matches : true);
  useEffect(() => {
    if (!mq) return undefined;
    const onChange = (e) => setOpen(e.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, [mq?.media]); // eslint-disable-line react-hooks/exhaustive-deps
  return [open, setOpen];
};

// A new page starts at the top. Without this a short page opened from a
// scrolled long one keeps the old scroll, so the top navigation is out of view.
const ScrollToTop = () => {
  const { pathname } = useLocation();
  useEffect(() => {
    window.scrollTo(0, 0);
  }, [pathname]);
  return null;
};

const Breadcrumbs = ({ data }) => {
  const { pathname } = useLocation();
  const items = breadcrumbsFor(pathname, data);
  return items ? <BreadcrumbGroup items={items} ariaLabel="Breadcrumbs" /> : null;
};

/**
 * Main App component
 * Handles data loading, routing, and layout
 */
function App() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [accountId, setAccountId] = useState('Unknown');
  const [availableAccounts, setAvailableAccounts] = useState([]);
  const [services, setServices] = useState([]);
  const [frameworks, setFrameworks] = useState([]);
  const [customPages, setCustomPages] = useState([]);
  const [showSuppressionModal, setShowSuppressionModal] = useState(false);
  const [navigationOpen, setNavigationOpen] = useDesktopNavigation();
  
  // Load data on mount
  useEffect(() => {
    const loadData = async () => {
      try {
        const reportData = await loadReportData();
        
        if (!reportData) {
          setError('Failed to load report data. Please ensure the file is not corrupted.');
          setLoading(false);
          return;
        }
        
        setData(reportData);
        setAccountId(getAccountId(reportData));
        setAvailableAccounts(discoverAccounts());
        setServices(getServices(reportData));
        setFrameworks(getFrameworks(reportData));
        setCustomPages(getCustomPages(reportData));
        setLoading(false);
      } catch (err) {
        console.error('Error loading data:', err);
        setError(`Error loading report data: ${err.message}`);
        setLoading(false);
      }
    };
    
    loadData();
  }, []);
  
  // Update account ID when URL changes (for account switching)
  useEffect(() => {
    const updateAccountId = () => {
      if (data) {
        const newAccountId = getAccountId(data);
        setAccountId(newAccountId);
      }
    };
    
    // Listen for URL changes (including hash changes)
    window.addEventListener('popstate', updateAccountId);
    window.addEventListener('hashchange', updateAccountId);
    
    return () => {
      window.removeEventListener('popstate', updateAccountId);
      window.removeEventListener('hashchange', updateAccountId);
    };
  }, [data]);
  
  // Handle suppression modal
  const handleSuppressionClick = () => {
    setShowSuppressionModal(true);
  };
  
  // Loading state
  if (loading) {
    return (
      <Box textAlign="center" padding={{ vertical: 'xxl' }}>
        <Spinner size="large" />
        <Box variant="h2" padding={{ top: 'm' }}>
          Loading Service Screener Report...
        </Box>
      </Box>
    );
  }
  
  // Error state
  if (error || !data) {
    return (
      <Box padding="l">
        <Alert
          type="error"
          header="Data Loading Failed"
        >
          <Box variant="p">
            {error || 'Unable to load report data. Please check:'}
          </Box>
          <ul>
            <li>File is not corrupted</li>
            <li>Browser console for errors</li>
            <li>File:// protocol is supported in your browser</li>
          </ul>
          <Box variant="p">
            If the problem persists, please try opening the file in a different browser 
            or contact support.
          </Box>
        </Alert>
      </Box>
    );
  }
  
  // Main app with routing
  return (
    <ErrorBoundary>
      <HashRouter>
        <SkipToContent />
        <ScrollToTop />
        {/* Sticky, and named in headerSelector, so AppLayout places its
            navigation below it instead of over it. */}
        <div id="h" style={{ position: 'sticky', top: 0, zIndex: 1002 }}>
          <ServiceScreenerTopNav 
            accountId={accountId}
            availableAccounts={availableAccounts}
            onAccountSwitch={switchAccount}
            hasSuppressions={hasSuppressions(data)}
            onSuppressionClick={handleSuppressionClick}
          />
        </div>
        
        <AppLayout
          headerSelector="#h"
          navigationOpen={navigationOpen}
          onNavigationChange={({ detail }) => setNavigationOpen(detail.open)}
          breadcrumbs={<Breadcrumbs data={data} />}
          navigation={
            <ServiceScreenerSideNav 
              services={services}
              frameworks={frameworks}
              customPages={customPages}
              data={data}
            />
          }
          content={
            <div id="main-content" tabIndex="-1">
              <Routes>
                <Route path="/" element={<Dashboard data={data} />} />
                <Route path="/risk-summary" element={<RiskSummary data={data} />} />
                <Route 
                  path="/service/guardduty" 
                  element={
                    data?.guardduty?.detail ? (
                      <GuardDutyDetail data={data} />
                    ) : (
                      <ServiceDetail data={data} />
                    )
                  } 
                />
                <Route path="/service/:serviceName" element={<ServiceDetail data={data} />} />
                <Route path="/framework/overview" element={<FrameworkOverview data={data} frameworks={frameworks} />} />
                <Route path="/framework/:frameworkName" element={<FrameworkDetail data={data} />} />
                <Route path="/findings-by-check" element={<FindingsByCheckPage data={data} />} />
                <Route path="/page/:pageName" element={<CustomPage data={data} />} />
              </Routes>
            </div>
          }
          toolsHide={true}
          navigationWidth={280}
          contentType="default"
          ariaLabels={{
            navigation: 'Side navigation',
            navigationClose: 'Close navigation',
            navigationToggle: 'Open navigation',
            notifications: 'Notifications',
            tools: 'Help panel',
            toolsClose: 'Close help panel',
            toolsToggle: 'Open help panel'
          }}
        />
        
        {/* Suppression Modal */}
        <SuppressionModal
          data={data}
          visible={showSuppressionModal}
          onDismiss={() => setShowSuppressionModal(false)}
        />
      </HashRouter>
    </ErrorBoundary>
  );
}

export default App;
