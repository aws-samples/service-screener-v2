import React from 'react';
import ReactDOM from 'react-dom/client';
import { I18nProvider } from '@cloudscape-design/components/i18n';
import enMessages from '@cloudscape-design/components/i18n/messages/all.en';
import App from './App';
import { initColorMode } from './utils/theme';

// Light or dark before the first paint, so the page does not flash.
initColorMode();

// Render the app. I18nProvider gives Cloudscape its built-in English labels
// (pagination arrows, property filter buttons, split panel), so no control is
// left without an accessible name.
ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <I18nProvider locale="en" messages={[enMessages]}>
      <App />
    </I18nProvider>
  </React.StrictMode>
);
