import React, { useState } from 'react';
import TopNavigation from '@cloudscape-design/components/top-navigation';
import { getColorMode, setColorMode } from '../utils/theme';

/**
 * TopNavigation component for Service Screener
 * Displays branding, account selector, and suppression indicator
 */
const ServiceScreenerTopNav = ({ accountId, availableAccounts = [], onAccountSwitch, hasSuppressions, onSuppressionClick }) => {
  const utilities = [];
  const [colorMode, setMode] = useState(getColorMode);

  // Light/dark switch; the choice is remembered (utils/theme.js).
  const toggleColorMode = () => {
    const next = colorMode === 'dark' ? 'light' : 'dark';
    setColorMode(next);
    setMode(next);
  };
  utilities.push({
    type: 'button',
    text: colorMode === 'dark' ? 'Light mode' : 'Dark mode',
    ariaLabel: colorMode === 'dark' ? 'Switch to light mode' : 'Switch to dark mode',
    iconName: 'light-dark',
    onClick: toggleColorMode
  });
  
  // Handle account switching
  const handleUtilityClick = (event) => {
    console.log('TopNavigation utility clicked:', event.detail);
    const { id } = event.detail;
    
    // Handle account switching
    if (availableAccounts.find(account => account.id === id)) {
      console.log('Switching to account:', id);
      if (onAccountSwitch) {
        onAccountSwitch(id);
      }
    }
  };
  
  // Debug logging
  console.log('TopNavigation render:', {
    accountId,
    availableAccounts,
    hasMultipleAccounts: availableAccounts.length > 1
  });
  
  // Add GitHub link
  utilities.push({
    type: 'button',
    text: 'Visit GitHub',
    href: 'https://github.com/aws-samples/service-screener-v2',
    external: true,
    iconName: 'external'
  });
  
  // Add suppression indicator if suppressions are active
  if (hasSuppressions) {
    utilities.push({
      type: 'button',
      text: 'Suppressions Active',
      onClick: onSuppressionClick,
      iconName: 'status-warning',
      variant: 'primary-button'
    });
  }
  
  // Add account selector if multiple accounts available
  if (availableAccounts.length > 1) {
    utilities.push({
      type: 'menu-dropdown',
      text: `${accountId || 'Unknown Account'}`,
      iconName: 'user-profile',
      items: availableAccounts.map(account => ({
        id: account.id,
        text: account.id === accountId ? `${account.label} (Current)` : account.label,
        disabled: account.id === accountId
      })),
      onItemClick: ({ detail }) => {
        console.log('Account menu item clicked:', detail);
        const { id } = detail;
        if (availableAccounts.find(account => account.id === id)) {
          console.log('Switching to account:', id);
          if (onAccountSwitch) {
            onAccountSwitch(id);
          }
        }
      }
    });
  } else {
    // Single account - show as info only
    utilities.push({
      type: 'menu-dropdown',
      text: accountId || 'Unknown Account',
      iconName: 'user-profile',
      items: [
        {
          id: 'account-info',
          text: `Account: ${accountId || 'Unknown'}`,
          disabled: true
        }
      ]
    });
  }
  
  return (
    // The id lets the service page's nested AppLayout size its split panel
    // below this bar (headerSelector in ServiceDetail.jsx).
    <div id="ssv2-top-nav">
      <TopNavigation
        identity={{
          href: '#/',
          title: 'Service Screener',
          logo: {
            src: 'data:image/svg+xml;base64,PHN2ZyB3aWR0aD0iNDAiIGhlaWdodD0iNDAiIHZpZXdCb3g9IjAgMCA0MCA0MCIgZmlsbD0ibm9uZSIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIj4KICA8cmVjdCB3aWR0aD0iNDAiIGhlaWdodD0iNDAiIHJ4PSI0IiBmaWxsPSIjMjMyRjNFIi8+CiAgPHBhdGggZD0iTTEyIDEySDI4VjE2SDEyVjEyWiIgZmlsbD0iI0ZGOTkwMCIvPgogIDxwYXRoIGQ9Ik0xMiAyMEgyOFYyNEgxMlYyMFoiIGZpbGw9IiNGRjk5MDAiLz4KICA8cGF0aCBkPSJNMTIgMjhIMjhWMzJIMTJWMjhaIiBmaWxsPSIjRkY5OTAwIi8+Cjwvc3ZnPgo=',
            alt: 'Service Screener'
          }
        }}
        utilities={utilities}
        onUtilityClick={handleUtilityClick}
        i18nStrings={{
          searchIconAriaLabel: 'Search',
          searchDismissIconAriaLabel: 'Close search',
          overflowMenuTriggerText: 'More',
          overflowMenuTitleText: 'All',
          overflowMenuBackIconAriaLabel: 'Back',
          overflowMenuDismissIconAriaLabel: 'Close menu'
        }}
      />
    </div>
  );
};

export default ServiceScreenerTopNav;
