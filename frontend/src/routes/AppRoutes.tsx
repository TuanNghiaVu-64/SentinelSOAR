import { Navigate, Route, Routes } from 'react-router-dom';
import { AppLayout } from '../layouts/AppLayout';
import { AlertDetailPage } from '../pages/AlertDetailPage';
import { AlertsPage } from '../pages/AlertsPage';
import { AssetsPage } from '../pages/AssetsPage';
import { IncidentDetailPage } from '../pages/IncidentDetailPage';
import { IncidentsPage } from '../pages/IncidentsPage';
import { InvestigationsIndexPage } from '../pages/InvestigationsIndexPage';
import { InvestigationWorkspacePage } from '../pages/InvestigationWorkspacePage';
import { LabOverviewPage } from '../pages/LabOverviewPage';
import { LabReplayPage } from '../pages/LabReplayPage';
import { LabRunDetailPage } from '../pages/LabRunDetailPage';
import { LabRunsPage } from '../pages/LabRunsPage';
import { LabSimulatePage } from '../pages/LabSimulatePage';
import { OverviewPage } from '../pages/OverviewPage';
import { ResponsePage } from '../pages/ResponsePage';

export function AppRoutes() {
  return (
    <Routes>
      <Route element={<AppLayout />}>
        {/* SOC Console */}
        <Route path="/" element={<OverviewPage />} />
        <Route path="/alerts" element={<AlertsPage />} />
        <Route path="/alerts/:alertId" element={<AlertDetailPage />} />
        <Route path="/incidents" element={<IncidentsPage />} />
        <Route path="/incidents/:incidentId" element={<IncidentDetailPage />} />
        <Route
          path="/incidents/:incidentId/investigation"
          element={<InvestigationWorkspacePage />}
        />
        <Route path="/investigations" element={<InvestigationsIndexPage />} />
        <Route path="/response" element={<ResponsePage />} />
        <Route path="/assets" element={<AssetsPage />} />

        {/* Attack Lab */}
        <Route path="/lab" element={<LabOverviewPage />} />
        <Route path="/lab/replay" element={<LabReplayPage />} />
        <Route path="/lab/simulate" element={<LabSimulatePage />} />
        <Route path="/lab/runs" element={<LabRunsPage />} />
        <Route path="/lab/runs/:runId" element={<LabRunDetailPage />} />

        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}
