import createClient from 'openapi-fetch';
import type { components, paths } from './schema';

export type UserInfo = components['schemas']['UserInfo'];
export type TokenResponse = components['schemas']['TokenResponse'];
export type AnalysisListItem = components['schemas']['AnalysisListItem'];
export type AnalysisDetailResponse = components['schemas']['AnalysisDetailResponse'];
export type AnalysisSummary = components['schemas']['AnalysisSummary'];
export type AnalysisFinding = components['schemas']['AnalysisFinding'];
export type EvaluationMetrics = components['schemas']['EvaluationMetrics'];
export type FlowRecord = components['schemas']['FlowRecord'];
export type FlowShapResponse = components['schemas']['FlowShapResponse'];
export type FlowsPageResponse = components['schemas']['FlowsPageResponse'];
export type FeatureContribution = components['schemas']['FeatureContribution'];
export type FeatureDriftReport = components['schemas']['FeatureDriftReport'];
export type SettingsResponse = components['schemas']['SettingsResponse'];
export type SettingsUpdateRequest = components['schemas']['SettingsUpdateRequest'];
export type SeverityRules = components['schemas']['SeverityRules'];
export type LiveInterfacesResponse = components['schemas']['LiveInterfacesResponse'];
export type LiveStartRequest = components['schemas']['LiveStartRequest'];
export type LiveStatusResponse = components['schemas']['LiveStatusResponse'];
export type LiveFlowEvent = components['schemas']['LiveFlowEvent'];
export type AlertRecord = components['schemas']['AlertRecord'];
export type AlertsPageResponse = components['schemas']['AlertsPageResponse'];
export type AlertStatsResponse = components['schemas']['AlertStatsResponse'];
export type AlertStatusType = AlertRecord['status'];

const TOKEN_STORAGE_KEY = 'eids_jwt_token';

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_STORAGE_KEY);
}

export function setStoredToken(token: string | null): void {
  if (token) {
    localStorage.setItem(TOKEN_STORAGE_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_STORAGE_KEY);
  }
}

export const apiClient = createClient<paths>({
  baseUrl: '',
});

apiClient.use({
  onRequest({ request }) {
    const token = getStoredToken();
    if (token) {
      request.headers.set('Authorization', `Bearer ${token}`);
    }
    return request;
  },
});

export interface UploadErrorPayload {
  message: string;
  missingColumns?: string[];
  statusCode: number;
}

export async function uploadAnalysisFile(file: File): Promise<{ job_id: string; status: string }> {
  const token = getStoredToken();
  const form = new FormData();
  form.append('file', file);

  const resp = await fetch('/api/analyses', {
    method: 'POST',
    headers: token ? { Authorization: `Bearer ${token}` } : {},
    body: form,
  });

  if (!resp.ok) {
    let body: { detail?: string; missing_columns?: string[] } = {};
    try {
      body = await resp.json();
    } catch {
      body = { detail: `Upload failed with HTTP ${resp.status}` };
    }
    const err: UploadErrorPayload = {
      message: body.detail || `Upload failed with HTTP ${resp.status}`,
      missingColumns: body.missing_columns,
      statusCode: resp.status,
    };
    throw err;
  }

  return (await resp.json()) as { job_id: string; status: string };
}

export async function downloadResultsCsv(jobId: string): Promise<void> {
  const token = getStoredToken();
  const resp = await fetch(`/api/analyses/${encodeURIComponent(jobId)}/download`, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (!resp.ok) {
    throw new Error(`Failed to download results (HTTP ${resp.status})`);
  }
  const blob = await resp.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `analysis_${jobId}_results.csv`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
