import React, { useCallback, useEffect, useState } from 'react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { RefreshCw, Search, X } from 'lucide-react';
import {
  apiClient,
  type AlertRecord,
  type AlertsPageResponse,
  type AlertStatsResponse,
  type AlertStatusType,
} from '../api/client';

const SEVERITY_STYLE: Record<string, string> = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/40',
  high: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
  medium: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  low: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
};

const STATUS_STYLE: Record<string, string> = {
  new: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
  acknowledged: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  false_positive: 'bg-slate-700/60 text-slate-300 border-slate-600',
  resolved: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
};

export const AlertsPage: React.FC = () => {
  const [alertsPage, setAlertsPage] = useState<AlertsPageResponse | null>(null);
  const [stats, setStats] = useState<AlertStatsResponse | null>(null);
  const [page, setPage] = useState(1);
  const [statusFilter, setStatusFilter] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState<AlertRecord | null>(null);
  const [editStatus, setEditStatus] = useState<AlertStatusType>('new');
  const [editNotes, setEditNotes] = useState('');
  const [saving, setSaving] = useState(false);

  const loadAlerts = useCallback(async () => {
    const [listResp, statsResp] = await Promise.all([
      apiClient.GET('/api/alerts', {
        params: {
          query: {
            page,
            page_size: 25,
            status: statusFilter || undefined,
            severity: severityFilter || undefined,
            search: search.trim() || undefined,
          },
        },
      }),
      apiClient.GET('/api/alerts/stats'),
    ]);
    if (listResp.data) setAlertsPage(listResp.data);
    if (statsResp.data) setStats(statsResp.data);
  }, [page, statusFilter, severityFilter, search]);

  useEffect(() => {
    void loadAlerts();
  }, [loadAlerts]);

  const openAlert = (a: AlertRecord) => {
    setSelected(a);
    setEditStatus(a.status);
    setEditNotes(a.analyst_notes || '');
  };

  const handleSave = async () => {
    if (!selected) return;
    setSaving(true);
    const { data } = await apiClient.PATCH('/api/alerts/{alert_id}', {
      params: { path: { alert_id: selected.id } },
      body: { status: editStatus, analyst_notes: editNotes },
    });
    setSaving(false);
    if (data) {
      setSelected(data);
      void loadAlerts();
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold text-white">Persisted Alerts (5-Min Buckets)</h1>
          <p className="text-sm text-slate-400">
            Grouped by (Source IP, Destination IP, Predicted Class) across 5-minute windows. No raw packet payloads stored.
          </p>
        </div>
        <button
          onClick={() => void loadAlerts()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 cursor-pointer"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh
        </button>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs text-slate-400">Total Grouped Alerts</div>
          <div className="text-2xl font-mono font-semibold text-white mt-1">{stats?.total ?? 0}</div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs text-slate-400">New</div>
          <div className="text-2xl font-mono font-semibold text-cyan-300 mt-1">
            {stats?.by_status?.new ?? 0}
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs text-slate-400">Critical / High</div>
          <div className="text-2xl font-mono font-semibold text-rose-400 mt-1">
            {(stats?.by_severity?.critical ?? 0) + (stats?.by_severity?.high ?? 0)}
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs text-slate-400">Resolved</div>
          <div className="text-2xl font-mono font-semibold text-emerald-300 mt-1">
            {stats?.by_status?.resolved ?? 0}
          </div>
        </div>
      </div>

      {/* Filters & Table */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap gap-2 items-center justify-between text-xs">
          <div className="flex flex-wrap gap-2">
            <select
              value={statusFilter}
              onChange={(e) => {
                setStatusFilter(e.target.value);
                setPage(1);
              }}
              className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-200"
            >
              <option value="">All statuses</option>
              <option value="new">New</option>
              <option value="acknowledged">Acknowledged</option>
              <option value="false_positive">False positive</option>
              <option value="resolved">Resolved</option>
            </select>

            <select
              value={severityFilter}
              onChange={(e) => {
                setSeverityFilter(e.target.value);
                setPage(1);
              }}
              className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-200"
            >
              <option value="">All severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>

          <div className="relative">
            <Search className="w-3.5 h-3.5 absolute left-2.5 top-2 text-slate-400" />
            <input
              type="text"
              placeholder="Search IP, class, notes..."
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setPage(1);
              }}
              className="pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-200"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-950/70 text-slate-400 uppercase">
              <tr>
                <th className="px-4 py-2.5">5m Bucket (UTC)</th>
                <th className="px-4 py-2.5">Source IP</th>
                <th className="px-4 py-2.5">Destination IP</th>
                <th className="px-4 py-2.5">Class</th>
                <th className="px-4 py-2.5">Severity</th>
                <th className="px-4 py-2.5">Status</th>
                <th className="px-4 py-2.5 text-right">Flows</th>
                <th className="px-4 py-2.5 text-right">Max Score</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(alertsPage?.items ?? []).length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-slate-400">
                    No persisted alerts match the current filters.
                  </td>
                </tr>
              ) : (
                (alertsPage?.items ?? []).map((a) => (
                  <tr key={a.id} onClick={() => openAlert(a)} className="hover:bg-slate-800/40 cursor-pointer">
                    <td className="px-4 py-2.5 font-mono text-slate-300">
                      {new Date(a.bucket_start).toLocaleString()}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-200">{a.source_ip || '-'}</td>
                    <td className="px-4 py-2.5 font-mono text-slate-300">{a.destination_ip || '-'}</td>
                    <td className="px-4 py-2.5 font-medium text-white">{a.predicted_class}</td>
                    <td className="px-4 py-2.5">
                      <span className={`px-2 py-0.5 rounded border uppercase text-[10px] ${SEVERITY_STYLE[a.severity]}`}>
                        {a.severity}
                      </span>
                    </td>
                    <td className="px-4 py-2.5">
                      <span className={`px-2 py-0.5 rounded border text-[10px] ${STATUS_STYLE[a.status]}`}>
                        {a.status}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono text-white">{a.flow_count}</td>
                    <td className="px-4 py-2.5 text-right font-mono text-amber-300">
                      {(a.max_attack_score * 100).toFixed(1)}%
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Alert Detail Drawer */}
      {selected && (
        <div className="fixed inset-0 z-50 bg-black/60 flex justify-end" onClick={() => setSelected(null)}>
          <div
            className="w-full max-w-lg bg-slate-900 border-l border-slate-800 h-full overflow-y-auto p-6 space-y-5"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <h3 className="text-base font-semibold text-white">{selected.predicted_class} Alert</h3>
                <p className="text-xs text-slate-400 font-mono">
                  {selected.source_ip || '-'} → {selected.destination_ip || '-'} • {selected.flow_count} flows
                </p>
              </div>
              <button
                onClick={() => setSelected(null)}
                className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-400 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="rounded-lg bg-amber-950/30 border border-amber-700/40 p-3 text-xs text-amber-200">
              {selected.advisory_action}
            </div>

            <div className="space-y-2">
              <h4 className="text-sm font-semibold text-white">Top Contributing Features (Attribution / SHAP)</h4>
              {selected.top_features && selected.top_features.length > 0 ? (
                <div className="h-48">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={selected.top_features} layout="vertical" margin={{ left: 20 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                      <XAxis type="number" stroke="#94a3b8" fontSize={11} />
                      <YAxis type="category" dataKey="feature" stroke="#cbd5e1" fontSize={10} width={140} />
                      <Tooltip
                        contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: '12px' }}
                      />
                      <Bar dataKey="attribution" fill="#22d3ee" radius={[0, 4, 4, 0]} />
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              ) : (
                <div className="text-xs text-slate-400">No feature attribution recorded for this alert.</div>
              )}
            </div>

            <div className="space-y-3 border-t border-slate-800 pt-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Workflow Status</label>
                <select
                  value={editStatus}
                  onChange={(e) => setEditStatus(e.target.value as AlertStatusType)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white"
                >
                  <option value="new">New</option>
                  <option value="acknowledged">Acknowledged</option>
                  <option value="false_positive">False Positive</option>
                  <option value="resolved">Resolved</option>
                </select>
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Analyst Notes</label>
                <textarea
                  rows={3}
                  value={editNotes}
                  onChange={(e) => setEditNotes(e.target.value)}
                  placeholder="Record triage notes..."
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white"
                />
              </div>
              <button
                onClick={() => void handleSave()}
                disabled={saving}
                className="w-full py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-semibold text-sm cursor-pointer"
              >
                {saving ? 'Saving...' : 'Update Alert'}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

