import React from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AppShell } from './components/AppShell';
import { ToastProvider } from './components/Toaster';
import { I18nProvider } from './lib/i18n';
import { ThemeProvider } from './lib/theme';
import { AccountsCockpitPage } from './pages/AccountsCockpitPage';
import { BidNoBidPage } from './pages/BidNoBidPage';
import { DashboardPage } from './pages/DashboardPage';
import { KamCockpitPage } from './pages/KamCockpitPage';
import { PipelineKanbanPage } from './pages/PipelineKanbanPage';
import { PublicBookingPage } from './pages/PublicBookingPage';
import { PublicSignPage } from './pages/PublicSignPage';
import { RfpWorkspacePage } from './pages/RfpWorkspacePage';
import { SerumGovernancePage } from './pages/SerumGovernancePage';

/**
 * Route tree keeping shell-less public endpoints (`/book/:slug`, `/sign/:token`)
 * strictly outside `<AppShell>` (eliminating the legacy shell-leak defect).
 */
export const AppRoutes: React.FC = () => (
  <Routes>
    {/* Shell-less public endpoints */}
    <Route path="/book/:slug" element={<PublicBookingPage />} />
    <Route path="/sign/:token" element={<PublicSignPage />} />

    {/* Authenticated Pre-Sales Cockpit routes inside AppShell */}
    <Route
      path="/*"
      element={
        <AppShell>
          <Routes>
            <Route path="/" element={<DashboardPage />} />
            <Route path="/accounts" element={<AccountsCockpitPage />} />
            <Route path="/pipeline" element={<PipelineKanbanPage />} />
            <Route path="/bid-matrix" element={<BidNoBidPage />} />
            <Route path="/rfp" element={<RfpWorkspacePage />} />
            <Route path="/kam" element={<KamCockpitPage />} />
            <Route path="/serum" element={<SerumGovernancePage />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </AppShell>
      }
    />
  </Routes>
);

export const App: React.FC = () => (
  <ThemeProvider>
    <I18nProvider>
      <ToastProvider>
        <BrowserRouter>
          <AppRoutes />
        </BrowserRouter>
      </ToastProvider>
    </I18nProvider>
  </ThemeProvider>
);

export default App;
