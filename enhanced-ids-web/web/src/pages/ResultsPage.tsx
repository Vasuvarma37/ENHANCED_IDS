import React, { useCallback, useEffect, useState } from 'react';
import { useParams } from 'react-router-dom';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { AlertTriangle, Download, Loader2, Search, ShieldAlert, X } from 'lucide-react';
import {
  apiClient,
  downloadResultsCsv,
  type AnalysisDetailResponse,
  type FlowRecord,
  type FlowShapResponse,
  type FlowsPageResponse,
} from '../api/client';

export const ResultsPage: React.FC = () => {
  const { jobId } = useParams<{ jobId: string }>();
  const [detail, setDetail] = useState<AnalysisDetailResponse | null>(null);
  const [flowsPage, setFlowsPage] = useState<FlowsPageResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [downloading, setDownloading] = useState(false);

  // Flow filters
  const [page, setPage] = useState(1);
  const [flaggedOnly, setFlaggedOnly] = useState(true);
  const [classFilter, setClassFilter] = useState('');
  const [minScore, setMinScore] = useState('');
  const [search, setSearch] = useState('');
  const [selectedFlow, setSelectedFlow] = useState<FlowRecord | null>(null);
  const [flowShap, setFlowShap] = useState<FlowShapResponse | null>(null);
  const [shapLoading, setShapLoading] = useState(false);
  const [shapError, setShapError] = useState<string | null>(null);

  useEffect(() => {
    setFlowShap(null);
    setShapError(null);
    setShapLoading(false);
  }, [selectedFlow?.id]);

  const handleComputeShap = async () => {
    if (!jobId || !selectedFlow) return;
    setShapLoading(true);
    setShapError(null);
    const { data, error: err } = await apiClient.POST('/api/analyses/{job_id}/flows/{flow_id}/shap', {
      params: { path: { job_id: jobId, flow_id: selectedFlow.id } },
    });
    setShapLoading(false);
    if (err || !data) {
      setShapError('Failed to compute KernelSHAP explanation (result CSV may no longer exist).');
      return;
    }
    setFlowShap(data);
  };

  const loadDetail = useCallback(async () => {
    if (!jobId) return;
    const { data, error: err } = await apiClient.GET('/api/analyses/{job_id}', {
      params: { path: { job_id: jobId } },
    });
    if (err || !data) {
      setError('Failed to load analysis job.');
    } else {
      setDetail(data);
      setError(null);
    }
    setLoading(false);
  }, [jobId]);

  const loadFlows = useCallback(async () => {
    if (!jobId || detail?.status !== 'completed') return;
    const parsedMin = minScore.trim() !== '' ? Number(minScore) : undefined;
    const { data } = await apiClient.GET('/api/analyses/{job_id}/flows', {
      params: {
        path: { job_id: jobId },
        query: {
          page,
          page_size: 25,
          flagged_only: flaggedOnly,
          predicted_class: classFilter || undefined,
          min_score: parsedMin !== undefined && !Number.isNaN(parsedMin) ? parsedMin : undefined,
          search: search.trim() || undefined,
        },
      },
    });
    if (data) setFlowsPage(data);
  }, [jobId, detail?.status, page, flaggedOnly, classFilter, minScore, search]);

  useEffect(() => {
    void loadDetail();
  }, [loadDetail]);

  useEffect(() => {
    if (!detail || detail.status === 'completed' || detail.status === 'failed') return;
    const t = window.setInterval(() => void loadDetail(), 800);
    return () => window.clearInterval(t);
  }, [detail, loadDetail]);

  useEffect(() => {
    void loadFlows();
  }, [loadFlows]);

  const handleDownload = async () => {
    if (!jobId) return;
    setDownloading(true);
    try {
      await downloadResultsCsv(jobId);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Download failed');
    } finally {
      setDownloading(false);
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center py-20 text-slate-400 gap-2">
        <Loader2 className="w-5 h-5 animate-spin text-cyan-400" />
        Loading analysis...
      </div>
    );
  }

  if (error || !detail) {
    return (
      <div className="rounded-xl border border-red-700/60 bg-red-950/50 p-6 text-red-200">
        {error || 'Analysis not found'}
      </div>
    );
  }

  if (detail.status === 'queued' || detail.status === 'processing') {
    const pct =
      detail.progress_total > 0
        ? Math.min(100, Math.round((detail.progress_processed / detail.progress_total) * 100))
        : 0;
    return (
      <div className="max-w-2xl mx-auto rounded-xl border border-slate-800 bg-slate-900/80 p-8 space-y-4">
        <div className="flex items-center gap-2 text-lg font-medium text-white">
          <Loader2 className="w-5 h-5 animate-spin text-cyan-400" />
          Processing {detail.original_filename}...
        </div>
        <div className="w-full h-3 rounded-full bg-slate-800 overflow-hidden">
          <div className="h-full bg-cyan-500 transition-all" style={{ width: `${pct}%` }} />
        </div>
        <div className="text-xs text-slate-400 font-mono">
          {detail.progress_processed.toLocaleString()} / {detail.progress_total.toLocaleString()} rows ({pct}%)
        </div>
      </div>
    );
  }

  if (detail.status === 'failed') {
    return (
      <div className="rounded-xl border border-red-700/60 bg-red-950/50 p-6 text-red-200 space-y-1">
        <div className="font-semibold">Analysis Failed</div>
        <div className="text-sm">{detail.error_message || 'Unknown error'}</div>
      </div>
    );
  }

  const summary = detail.summary!;
  const evaluation = detail.evaluation;
  const classChartData = Object.entries(summary.class_counts).map(([name, count]) => ({
    name,
    count,
    isBenign: name === 'BENIGN',
  }));
  const availableClasses = Object.keys(summary.class_counts);

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white">{detail.original_filename}</h1>
          <p className="text-xs text-slate-400 mt-0.5 font-mono">
            Job {detail.id} • Uploaded by {detail.created_by} • {new Date(detail.created_at).toLocaleString()}
          </p>
        </div>
        <button
          onClick={() => void handleDownload()}
          disabled={downloading}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-semibold text-sm transition cursor-pointer"
        >
          <Download className="w-4 h-4" />
          {downloading ? 'Downloading...' : 'Download Results CSV'}
        </button>
      </div>

      {/* Feature Drift Banner (when PCAP extractor drift is evaluated) */}
      {summary.feature_drift && (
        <div
          className={`rounded-xl border p-4 text-xs space-y-2 ${
            summary.feature_drift.high_drift
              ? 'border-amber-600/70 bg-amber-950/40 text-amber-100'
              : 'border-slate-700 bg-slate-900/70 text-slate-300'
          }`}
        >
          <div className="flex items-start gap-2.5">
            <AlertTriangle
              className={`w-4 h-4 shrink-0 mt-0.5 ${
                summary.feature_drift.high_drift ? 'text-amber-400' : 'text-cyan-400'
              }`}
            />
            <div>
              <div className="font-semibold">
                {summary.feature_drift.high_drift
                  ? 'Feature Drift Warning (PCAP Extractor vs CICIDS2017 Training Stats)'
                  : 'Extractor Feature Drift Check'}
              </div>
              <div className="mt-0.5">{summary.feature_drift.message}</div>
            </div>
          </div>
          {summary.feature_drift.top_drifting_features &&
            summary.feature_drift.top_drifting_features.length > 0 && (
              <div className="flex flex-wrap gap-2 pt-1">
                {summary.feature_drift.top_drifting_features.slice(0, 6).map((df) => (
                  <span
                    key={df.feature}
                    className="px-2 py-0.5 rounded bg-slate-950/80 border border-slate-700 font-mono text-[11px]"
                  >
                    {df.feature}: |z|={df.z_shift.toFixed(2)}
                  </span>
                ))}
              </div>
            )}
        </div>
      )}

      {/* Summary KPI Cards */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs text-slate-400">Total Flows</div>
          <div className="text-2xl font-semibold text-white mt-1 font-mono">
            {summary.total_rows.toLocaleString()}
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs text-slate-400">Flagged Attacks</div>
          <div className="text-2xl font-semibold text-rose-400 mt-1 font-mono">
            {summary.flagged_count.toLocaleString()}{' '}
            <span className="text-sm text-rose-300/80">({summary.flagged_pct.toFixed(2)}%)</span>
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs text-slate-400">Grouped Findings</div>
          <div className="text-2xl font-semibold text-amber-300 mt-1 font-mono">
            {(detail.findings ?? []).length.toLocaleString()}
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs text-slate-400">Rows With Invalid Values</div>
          <div className="text-2xl font-semibold text-slate-200 mt-1 font-mono">
            {summary.invalid_value_rows.toLocaleString()}
          </div>
        </div>
      </div>

      {/* Charts Row 1: Class Distribution + Timeline (if timestamp exists) */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h2 className="text-sm font-semibold text-white mb-4">Predicted Class Distribution</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={classChartData} margin={{ top: 8, right: 16, left: 0, bottom: 32 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis
                  dataKey="name"
                  stroke="#94a3b8"
                  fontSize={11}
                  angle={-25}
                  textAnchor="end"
                  interval={0}
                />
                <YAxis stroke="#94a3b8" fontSize={11} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: '12px' }}
                />
                <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                  {classChartData.map((entry) => (
                    <Cell key={entry.name} fill={entry.isBenign ? '#10b981' : '#f43f5e'} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {summary.has_timestamp_column && summary.timeline && summary.timeline.length > 0 && (
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <h2 className="text-sm font-semibold text-white mb-4">Traffic &amp; Flagged Timeline</h2>
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={summary.timeline} margin={{ top: 8, right: 16, left: 0, bottom: 8 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis
                    dataKey="bucket"
                    stroke="#94a3b8"
                    fontSize={10}
                    tickFormatter={(v: string) => v.slice(11, 16) || v}
                  />
                  <YAxis stroke="#94a3b8" fontSize={11} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: '12px' }}
                  />
                  <Area type="monotone" dataKey="total" stroke="#38bdf8" fill="#0ea5e9" fillOpacity={0.2} />
                  <Area type="monotone" dataKey="flagged" stroke="#f43f5e" fill="#f43f5e" fillOpacity={0.4} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          </div>
        )}

        {/* Top Contributing Features across flagged flows */}
        {(summary.top_contributing_features ?? []).length > 0 && (
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <h2 className="text-sm font-semibold text-white">Top Contributing Features (Flagged Flows)</h2>
            <p className="text-xs text-slate-400 mb-3">
              Method: {summary.attribution_method}
            </p>
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={summary.top_contributing_features}
                  layout="vertical"
                  margin={{ top: 4, right: 20, left: 40, bottom: 4 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis type="number" stroke="#94a3b8" fontSize={11} />
                  <YAxis type="category" dataKey="feature" stroke="#cbd5e1" fontSize={11} width={140} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: '12px' }}
                  />
                  <Bar dataKey="mean_abs_attribution" name="Mean |Attribution|" fill="#22d3ee" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        )}

        {/* Top Source IPs (only when IP columns exist) */}
        {summary.has_ip_columns && summary.top_source_ips && summary.top_source_ips.length > 0 && (
          <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <h2 className="text-sm font-semibold text-white mb-4">Top Source IPs by Flagged Flows</h2>
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={summary.top_source_ips}
                  layout="vertical"
                  margin={{ top: 4, right: 20, left: 20, bottom: 4 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis type="number" stroke="#94a3b8" fontSize={11} />
                  <YAxis type="category" dataKey="source_ip" stroke="#cbd5e1" fontSize={11} width={120} />
                  <Tooltip
                    contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: '12px' }}
                  />
                  <Bar dataKey="flagged_count" name="Flagged Flows" fill="#fb7185" radius={[0, 4, 4, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        )}
      </div>

      {/* Labelled Evaluation Section (shown only when Label column existed) */}
      {evaluation && (
        <div className="rounded-xl border border-cyan-800/40 bg-slate-900/80 p-5 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-white">Evaluation on labelled data</h2>
              <p className="text-xs text-slate-400">
                Labels normalised with `merged_labels` over {evaluation.labelled_rows.toLocaleString()} labelled flows.
              </p>
            </div>
            <div className="flex gap-4">
              <div className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-800">
                <div className="text-[11px] text-slate-400">Accuracy</div>
                <div className="text-lg font-mono font-semibold text-emerald-400">
                  {(evaluation.accuracy * 100).toFixed(2)}%
                </div>
              </div>
              <div className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-800">
                <div className="text-[11px] text-slate-400">False-Alarm Rate (BENIGN flagged)</div>
                <div className="text-lg font-mono font-semibold text-amber-300">
                  {evaluation.false_alarm_rate !== null && evaluation.false_alarm_rate !== undefined
                    ? `${(evaluation.false_alarm_rate * 100).toFixed(2)}%`
                    : 'N/A'}
                </div>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div>
              <h3 className="text-xs font-semibold uppercase text-slate-400 mb-2">Per-Class Recall</h3>
              <div className="rounded-lg border border-slate-800 overflow-hidden">
                <table className="w-full text-xs">
                  <thead className="bg-slate-950 text-slate-400">
                    <tr>
                      <th className="px-3 py-2 text-left">Class</th>
                      <th className="px-3 py-2 text-right">Support</th>
                      <th className="px-3 py-2 text-right">Recall</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800">
                    {Object.entries(evaluation.per_class_recall).map(([cls, rec]) => (
                      <tr key={cls}>
                        <td className="px-3 py-1.5 text-slate-200">{cls}</td>
                        <td className="px-3 py-1.5 text-right font-mono text-slate-400">
                          {evaluation.per_class_support[cls]}
                        </td>
                        <td className="px-3 py-1.5 text-right font-mono text-emerald-300">
                          {(rec * 100).toFixed(2)}%
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div>
              <h3 className="text-xs font-semibold uppercase text-slate-400 mb-2">
                Confusion Matrix (Rows = Actual, Cols = Predicted)
              </h3>
              <div className="overflow-x-auto rounded-lg border border-slate-800">
                <table className="text-[10px] font-mono w-full">
                  <thead className="bg-slate-950 text-slate-400">
                    <tr>
                      <th className="px-2 py-1.5 text-left">Actual \ Pred</th>
                      {evaluation.confusion_matrix.labels.map((lbl) => (
                        <th key={lbl} className="px-1.5 py-1.5 text-center whitespace-nowrap">
                          {lbl.slice(0, 8)}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {evaluation.confusion_matrix.matrix.map((row, ri) => {
                      const rowSum = row.reduce((a, b) => a + b, 0);
                      if (rowSum === 0) return null;
                      const rowLbl = evaluation.confusion_matrix.labels[ri];
                      return (
                        <tr key={rowLbl}>
                          <td className="px-2 py-1 text-slate-200 whitespace-nowrap bg-slate-950/60">
                            {rowLbl}
                          </td>
                          {row.map((val, ci) => (
                            <td
                              key={ci}
                              className={`px-1.5 py-1 text-center ${
                                ri === ci && val > 0
                                  ? 'bg-emerald-500/20 text-emerald-300 font-semibold'
                                  : val > 0
                                    ? 'bg-rose-500/20 text-rose-300'
                                    : 'text-slate-600'
                              }`}
                            >
                              {val}
                            </td>
                          ))}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Grouped Findings Table */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-amber-400" />
            <h2 className="text-sm font-semibold text-white">
              Grouped Findings ({(detail.findings ?? []).length})
            </h2>
          </div>
          <span className="text-xs text-slate-400">
            Grouped by {summary.has_ip_columns ? '(Source IP, Destination IP, Class)' : '(Class)'}
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-950/70 text-slate-400 uppercase">
              <tr>
                {summary.has_ip_columns && <th className="px-4 py-2.5">Source IP</th>}
                {summary.has_ip_columns && <th className="px-4 py-2.5">Destination IP</th>}
                <th className="px-4 py-2.5">Predicted Class</th>
                <th className="px-4 py-2.5 text-right">Flows</th>
                <th className="px-4 py-2.5 text-right">Max Score</th>
                <th className="px-4 py-2.5">Advisory Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(detail.findings ?? []).length === 0 ? (
                <tr>
                  <td colSpan={6} className="px-4 py-6 text-center text-slate-400">
                    No attack flows flagged in this capture.
                  </td>
                </tr>
              ) : (
                (detail.findings ?? []).map((f, idx) => (
                  <tr key={idx} className="hover:bg-slate-800/30">
                    {summary.has_ip_columns && (
                      <td className="px-4 py-2.5 font-mono text-slate-200">{f.source_ip || '-'}</td>
                    )}
                    {summary.has_ip_columns && (
                      <td className="px-4 py-2.5 font-mono text-slate-300">{f.destination_ip || '-'}</td>
                    )}
                    <td className="px-4 py-2.5">
                      <span className="px-2 py-0.5 rounded bg-rose-500/15 text-rose-300 border border-rose-500/30 font-medium">
                        {f.predicted_class}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono text-white">{f.flow_count}</td>
                    <td className="px-4 py-2.5 text-right font-mono text-amber-300">
                      {(f.max_attack_score * 100).toFixed(1)}%
                    </td>
                    <td className="px-4 py-2.5 text-slate-300">{f.advisory_action}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Flows Table with Filters & Attribution Drawer */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-sm font-semibold text-white">Flows Explorer</h2>
            <p className="text-xs text-slate-400">
              Click any flagged flow to inspect top-5 {summary.attribution_method}.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={flaggedOnly}
                onChange={(e) => {
                  setFlaggedOnly(e.target.checked);
                  setPage(1);
                }}
              />
              Flagged only
            </label>

            <select
              value={classFilter}
              onChange={(e) => {
                setClassFilter(e.target.value);
                setPage(1);
              }}
              className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-200"
            >
              <option value="">All classes</option>
              {availableClasses.map((cls) => (
                <option key={cls} value={cls}>
                  {cls}
                </option>
              ))}
            </select>

            <input
              type="number"
              min="0"
              max="1"
              step="0.05"
              placeholder="Min score (0-1)"
              value={minScore}
              onChange={(e) => {
                setMinScore(e.target.value);
                setPage(1);
              }}
              className="w-32 px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-200"
            />

            <div className="relative">
              <Search className="w-3.5 h-3.5 absolute left-2.5 top-2 text-slate-400" />
              <input
                type="text"
                placeholder="Search IP / Flow ID..."
                value={search}
                onChange={(e) => {
                  setSearch(e.target.value);
                  setPage(1);
                }}
                className="pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-slate-200"
              />
            </div>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-950/70 text-slate-400 uppercase">
              <tr>
                <th className="px-4 py-2.5">Row</th>
                {summary.has_ip_columns && <th className="px-4 py-2.5">Source</th>}
                {summary.has_ip_columns && <th className="px-4 py-2.5">Destination</th>}
                <th className="px-4 py-2.5">Dst Port</th>
                <th className="px-4 py-2.5">Predicted Class</th>
                <th className="px-4 py-2.5 text-right">Attack Score</th>
                <th className="px-4 py-2.5 text-right">Confidence</th>
                <th className="px-4 py-2.5">Top Feature ({summary.attribution_method})</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(flowsPage?.items ?? []).length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-slate-400">
                    No matching flows.
                  </td>
                </tr>
              ) : (
                (flowsPage?.items ?? []).map((flow) => (
                  <tr
                    key={flow.id}
                    onClick={() => setSelectedFlow(flow)}
                    className="hover:bg-slate-800/50 cursor-pointer transition"
                  >
                    <td className="px-4 py-2 font-mono text-slate-400">{flow.row_index}</td>
                    {summary.has_ip_columns && (
                      <td className="px-4 py-2 font-mono text-slate-200">
                        {flow.source_ip || '-'}
                        {flow.source_port ? `:${flow.source_port}` : ''}
                      </td>
                    )}
                    {summary.has_ip_columns && (
                      <td className="px-4 py-2 font-mono text-slate-300">{flow.destination_ip || '-'}</td>
                    )}
                    <td className="px-4 py-2 font-mono text-slate-300">{flow.destination_port ?? '-'}</td>
                    <td className="px-4 py-2">
                      <span
                        className={`px-2 py-0.5 rounded border font-medium ${
                          flow.flagged
                            ? 'bg-rose-500/15 text-rose-300 border-rose-500/30'
                            : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                        }`}
                      >
                        {flow.predicted_class}
                      </span>
                    </td>
                    <td className="px-4 py-2 text-right font-mono text-amber-300">
                      {(flow.attack_score * 100).toFixed(2)}%
                    </td>
                    <td className="px-4 py-2 text-right font-mono text-slate-300">
                      {(flow.confidence * 100).toFixed(2)}%
                    </td>
                    <td className="px-4 py-2 text-slate-300 font-mono">
                      {flow.top_features && flow.top_features[0]
                        ? `${flow.top_features[0].feature} (${flow.top_features[0].attribution.toFixed(3)})`
                        : '-'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>

        {/* Pagination */}
        {flowsPage && (
          <div className="px-5 py-3 border-t border-slate-800 flex items-center justify-between text-xs text-slate-400">
            <span>
              Page {flowsPage.page} of {flowsPage.total_pages} ({flowsPage.total.toLocaleString()} matching flows)
            </span>
            <div className="flex gap-2">
              <button
                disabled={page <= 1}
                onClick={() => setPage((p) => Math.max(1, p - 1))}
                className="px-3 py-1 rounded border border-slate-700 bg-slate-950 disabled:opacity-40 text-slate-200 cursor-pointer"
              >
                Previous
              </button>
              <button
                disabled={page >= flowsPage.total_pages}
                onClick={() => setPage((p) => p + 1)}
                className="px-3 py-1 rounded border border-slate-700 bg-slate-950 disabled:opacity-40 text-slate-200 cursor-pointer"
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Flow Detail Drawer */}
      {selectedFlow && (
        <div className="fixed inset-0 z-50 bg-black/60 flex justify-end" onClick={() => setSelectedFlow(null)}>
          <div
            className="w-full max-w-lg bg-slate-900 border-l border-slate-800 h-full overflow-y-auto p-6 space-y-5"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <h3 className="text-base font-semibold text-white">Flow #{selectedFlow.row_index}</h3>
                <p className="text-xs text-slate-400 font-mono">{selectedFlow.flow_id || 'No Flow ID'}</p>
              </div>
              <button
                onClick={() => setSelectedFlow(null)}
                className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-400 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <div className="text-slate-400">Predicted Class</div>
                <div className="text-sm font-semibold text-white mt-0.5">{selectedFlow.predicted_class}</div>
              </div>
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <div className="text-slate-400">Attack Score</div>
                <div className="text-sm font-mono font-semibold text-rose-300 mt-0.5">
                  {(selectedFlow.attack_score * 100).toFixed(2)}%
                </div>
              </div>
              {selectedFlow.source_ip && (
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-slate-400">Source</div>
                  <div className="font-mono text-slate-200 mt-0.5">
                    {selectedFlow.source_ip}:{selectedFlow.source_port ?? '-'}
                  </div>
                </div>
              )}
              {selectedFlow.destination_ip && (
                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-slate-400">Destination</div>
                  <div className="font-mono text-slate-200 mt-0.5">
                    {selectedFlow.destination_ip}:{selectedFlow.destination_port ?? '-'}
                  </div>
                </div>
              )}
              {selectedFlow.true_label && (
                <div className="col-span-2 p-3 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-slate-400">Ground-Truth Label</div>
                  <div className="font-mono text-cyan-300 mt-0.5">{selectedFlow.true_label}</div>
                </div>
              )}
            </div>

            <div className="space-y-3">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <h4 className="text-sm font-semibold text-white">
                    {flowShap ? flowShap.method : (detail.attribution_method || 'Feature attribution')}
                  </h4>
                  <p className="text-xs text-slate-400">
                    {flowShap
                      ? 'Exact KernelSHAP values across all 31 selected normalised features.'
                      : "Top 5 selected normalised features contributing to this flow's predicted class."}
                  </p>
                </div>
                <button
                  type="button"
                  disabled={shapLoading}
                  onClick={() => void handleComputeShap()}
                  className="shrink-0 inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-xs text-cyan-200 disabled:opacity-50 cursor-pointer"
                >
                  {shapLoading && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  {shapLoading ? 'Computing...' : flowShap ? 'Recompute SHAP' : 'Explain with KernelSHAP'}
                </button>
              </div>

              {shapError && (
                <div className="text-xs text-red-200 bg-red-950/50 border border-red-700/60 rounded-lg px-3 py-2">
                  {shapError}
                </div>
              )}

              {flowShap ? (
                <>
                  <div className="grid grid-cols-3 gap-2 text-xs font-mono">
                    <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                      <div className="text-slate-400 font-sans">Base Value E[f]</div>
                      <div className="text-slate-200 mt-0.5">{flowShap.base_value.toFixed(4)}</div>
                    </div>
                    <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                      <div className="text-slate-400 font-sans">SHAP Sum</div>
                      <div className="text-cyan-300 mt-0.5">
                        {flowShap.shap_sum >= 0 ? '+' : ''}
                        {flowShap.shap_sum.toFixed(4)}
                      </div>
                    </div>
                    <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                      <div className="text-slate-400 font-sans">Pred Prob</div>
                      <div className="text-white mt-0.5">{(flowShap.predicted_probability * 100).toFixed(2)}%</div>
                    </div>
                  </div>

                  <div className="h-64">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart
                        data={flowShap.contributions.slice(0, 10)}
                        layout="vertical"
                        margin={{ top: 4, right: 16, left: 20, bottom: 4 }}
                      >
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                        <XAxis type="number" stroke="#94a3b8" fontSize={11} />
                        <YAxis type="category" dataKey="feature" stroke="#cbd5e1" fontSize={10} width={145} />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: '#0f172a',
                            borderColor: '#334155',
                            fontSize: '12px',
                          }}
                        />
                        <Bar dataKey="attribution" name="SHAP Value" radius={[0, 4, 4, 0]}>
                          {flowShap.contributions.slice(0, 10).map((entry) => (
                            <Cell
                              key={entry.feature}
                              fill={entry.attribution >= 0 ? '#f43f5e' : '#22d3ee'}
                            />
                          ))}
                        </Bar>
                      </BarChart>
                    </ResponsiveContainer>
                  </div>

                  <div className="rounded-lg border border-slate-800 overflow-hidden max-h-72 overflow-y-auto">
                    <table className="w-full text-xs">
                      <thead className="bg-slate-950 text-slate-400 sticky top-0">
                        <tr>
                          <th className="px-3 py-2 text-left">Feature</th>
                          <th className="px-3 py-2 text-right">Normalised Val</th>
                          <th className="px-3 py-2 text-right">SHAP Value</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800 font-mono">
                        {flowShap.contributions.map((tf) => (
                          <tr key={tf.feature}>
                            <td className="px-3 py-1.5 text-slate-200 font-sans">{tf.feature}</td>
                            <td className="px-3 py-1.5 text-right text-slate-300">{tf.value.toFixed(4)}</td>
                            <td
                              className={`px-3 py-1.5 text-right ${
                                tf.attribution >= 0 ? 'text-rose-300' : 'text-cyan-300'
                              }`}
                            >
                              {tf.attribution >= 0 ? '+' : ''}
                              {tf.attribution.toFixed(5)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </>
              ) : selectedFlow.top_features && selectedFlow.top_features.length > 0 ? (
                <>
                  <div className="h-52">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart
                        data={selectedFlow.top_features}
                        layout="vertical"
                        margin={{ top: 4, right: 16, left: 20, bottom: 4 }}
                      >
                        <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                        <XAxis type="number" stroke="#94a3b8" fontSize={11} />
                        <YAxis type="category" dataKey="feature" stroke="#cbd5e1" fontSize={10} width={140} />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: '#0f172a',
                            borderColor: '#334155',
                            fontSize: '12px',
                          }}
                        />
                        <Bar dataKey="attribution" name="Attribution" fill="#22d3ee" radius={[0, 4, 4, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>

                  <div className="rounded-lg border border-slate-800 overflow-hidden">
                    <table className="w-full text-xs">
                      <thead className="bg-slate-950 text-slate-400">
                        <tr>
                          <th className="px-3 py-2 text-left">Feature</th>
                          <th className="px-3 py-2 text-right">Normalised Val</th>
                          <th className="px-3 py-2 text-right">Attribution</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-800 font-mono">
                        {selectedFlow.top_features.map((tf) => (
                          <tr key={tf.feature}>
                            <td className="px-3 py-1.5 text-slate-200 font-sans">{tf.feature}</td>
                            <td className="px-3 py-1.5 text-right text-slate-300">{tf.value.toFixed(4)}</td>
                            <td className="px-3 py-1.5 text-right text-cyan-300">
                              {tf.attribution.toFixed(5)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </>
              ) : (
                <div className="text-xs text-slate-400 rounded-lg border border-slate-800 p-4 bg-slate-950">
                  No per-flow batch attribution recorded (either BENIGN flow or beyond cap). Click
                  &quot;Explain with KernelSHAP&quot; above to run SHAP on this flow.
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};

