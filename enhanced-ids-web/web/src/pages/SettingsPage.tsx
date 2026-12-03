import React, { useEffect, useState } from 'react';
import { Save, Trash2 } from 'lucide-react';
import { apiClient, type SettingsResponse } from '../api/client';
import { useAuth } from '../context/AuthContext';

export const SettingsPage: React.FC = () => {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';

  const [cfg, setCfg] = useState<SettingsResponse | null>(null);
  const [benignBoost, setBenignBoost] = useState(1.0);
  const [driftThreshold, setDriftThreshold] = useState(1.0);
  const [retentionDays, setRetentionDays] = useState(30);
  const [attributionMethod, setAttributionMethod] = useState<'gradient_x_input' | 'shap_gradient'>(
    'gradient_x_input',
  );
  const [critScore, setCritScore] = useState(0.95);
  const [critFlows, setCritFlows] = useState(10);
  const [highScore, setHighScore] = useState(0.85);
  const [highFlows, setHighFlows] = useState(3);
  const [medScore, setMedScore] = useState(0.6);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    const load = async () => {
      const { data } = await apiClient.GET('/api/settings');
      if (data) {
        setCfg(data);
        setBenignBoost(data.benign_boost);
        setDriftThreshold(data.drift_z_threshold);
        setRetentionDays(data.alert_retention_days);
        setAttributionMethod(data.attribution_method ?? 'gradient_x_input');
        setCritScore(data.severity_rules.critical_min_score ?? 0.95);
        setCritFlows(data.severity_rules.critical_min_flows ?? 10);
        setHighScore(data.severity_rules.high_min_score ?? 0.85);
        setHighFlows(data.severity_rules.high_min_flows ?? 3);
        setMedScore(data.severity_rules.medium_min_score ?? 0.6);
      }
    };
    void load();
  }, []);

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatusMsg(null);
    setErrorMsg(null);
    const { data, error } = await apiClient.PATCH('/api/settings', {
      body: {
        benign_boost: benignBoost,
        drift_z_threshold: driftThreshold,
        alert_retention_days: retentionDays,
        attribution_method: attributionMethod,
        severity_rules: {
          critical_min_score: critScore,
          critical_min_flows: critFlows,
          high_min_score: highScore,
          high_min_flows: highFlows,
          medium_min_score: medScore,
          high_risk_classes: cfg?.severity_rules.high_risk_classes ?? ['DDoS', 'DoS Hulk', 'Bot', 'Web Attack'],
        },
      },
    });
    if (error || !data) {
      setErrorMsg('Failed to update settings (admin role required).');
      return;
    }
    setCfg(data);
    setStatusMsg('Settings updated successfully.');
  };

  const handlePrune = async () => {
    setStatusMsg(null);
    const { data } = await apiClient.POST('/api/alerts/prune');
    if (data) {
      setStatusMsg(`Pruned ${data.deleted_count} expired alert(s) older than ${data.retention_days} day(s).`);
    }
  };

  return (
    <div className="max-w-3xl mx-auto space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-white">Detector &amp; Alert Settings</h1>
        <p className="text-sm text-slate-400">
          Thresholds, benign probability calibration, drift warning sensitivity, and alert severity rules.
        </p>
      </div>

      {!isAdmin && (
        <div className="rounded-lg border border-amber-700/50 bg-amber-950/40 px-4 py-3 text-xs text-amber-200">
          Read-only view: administrator role is required to modify settings.
        </div>
      )}

      <form onSubmit={handleSave} className="rounded-xl border border-slate-800 bg-slate-900/70 p-6 space-y-5">
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">
              Benign Boost Multiplier (&ge; 1.0)
            </label>
            <input
              type="number"
              step="0.1"
              min={1}
              max={100}
              disabled={!isAdmin}
              value={benignBoost}
              onChange={(e) => setBenignBoost(Number(e.target.value))}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white disabled:opacity-50"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">
              Feature Drift |z| Threshold
            </label>
            <input
              type="number"
              step="0.1"
              min={0.2}
              max={10}
              disabled={!isAdmin}
              value={driftThreshold}
              onChange={(e) => setDriftThreshold(Number(e.target.value))}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white disabled:opacity-50"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1">
              Alert Retention (Days)
            </label>
            <input
              type="number"
              min={1}
              max={3650}
              disabled={!isAdmin}
              value={retentionDays}
              onChange={(e) => setRetentionDays(Number(e.target.value))}
              className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white disabled:opacity-50"
            />
          </div>
        </div>

        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1">
            Batch Explainability Method
          </label>
          <select
            disabled={!isAdmin}
            value={attributionMethod}
            onChange={(e) => setAttributionMethod(e.target.value as 'gradient_x_input' | 'shap_gradient')}
            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white disabled:opacity-50"
          >
            <option value="gradient_x_input">Feature Attribution (Gradient x Input — Fast, 200 cap)</option>
            <option value="shap_gradient">SHAP GradientExplainer (Expected Gradients — 50 cap)</option>
          </select>
          <p className="text-[11px] text-slate-400 mt-1">
            Applies to new uploads and live/replay streams. Exact KernelSHAP (all 31 features) can also be run on any individual flow from the inspection drawer.
          </p>
        </div>

        <div className="border-t border-slate-800 pt-4 space-y-3">
          <h2 className="text-sm font-semibold text-white">Alert Severity Rules (5-Minute Buckets)</h2>
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs">
            <div>
              <label className="block text-slate-400 mb-1">Critical Min Score</label>
              <input
                type="number"
                step="0.01"
                min={0}
                max={1}
                disabled={!isAdmin}
                value={critScore}
                onChange={(e) => setCritScore(Number(e.target.value))}
                className="w-full px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-white"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Critical Min Flows</label>
              <input
                type="number"
                min={1}
                disabled={!isAdmin}
                value={critFlows}
                onChange={(e) => setCritFlows(Number(e.target.value))}
                className="w-full px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-white"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">High Min Score</label>
              <input
                type="number"
                step="0.01"
                min={0}
                max={1}
                disabled={!isAdmin}
                value={highScore}
                onChange={(e) => setHighScore(Number(e.target.value))}
                className="w-full px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-white"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">High Min Flows</label>
              <input
                type="number"
                min={1}
                disabled={!isAdmin}
                value={highFlows}
                onChange={(e) => setHighFlows(Number(e.target.value))}
                className="w-full px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-white"
              />
            </div>
            <div>
              <label className="block text-slate-400 mb-1">Medium Min Score</label>
              <input
                type="number"
                step="0.01"
                min={0}
                max={1}
                disabled={!isAdmin}
                value={medScore}
                onChange={(e) => setMedScore(Number(e.target.value))}
                className="w-full px-2.5 py-1.5 rounded bg-slate-950 border border-slate-700 text-white"
              />
            </div>
          </div>
        </div>

        {statusMsg && (
          <div className="rounded-lg border border-emerald-700/60 bg-emerald-950/50 px-3 py-2 text-xs text-emerald-200">
            {statusMsg}
          </div>
        )}
        {errorMsg && (
          <div className="rounded-lg border border-red-700/60 bg-red-950/50 px-3 py-2 text-xs text-red-200">
            {errorMsg}
          </div>
        )}

        {isAdmin && (
          <div className="flex items-center justify-between pt-2">
            <button
              type="button"
              onClick={() => void handlePrune()}
              className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Prune Expired Alerts
            </button>
            <button
              type="submit"
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm cursor-pointer"
            >
              <Save className="w-4 h-4" />
              Save Settings
            </button>
          </div>
        )}
      </form>
    </div>
  );
};

