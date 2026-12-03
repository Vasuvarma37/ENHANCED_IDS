import React, { useCallback, useEffect, useRef, useState } from 'react';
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
import { AlertTriangle, Play, Radio, Square, X } from 'lucide-react';
import {
  apiClient,
  getStoredToken,
  type FlowShapResponse,
  type LiveFlowEvent,
  type LiveInterfacesResponse,
  type LiveStatusResponse,
} from '../api/client';
import { useAuth } from '../context/AuthContext';

interface WsAlertFeedItem {
  id: string;
  bucket_start: string;
  source_ip: string;
  destination_ip: string;
  predicted_class: string;
  severity: string;
  status: string;
  flow_count: number;
  max_attack_score: number;
  advisory_action: string;
}

const SEVERITY_BADGE: Record<string, string> = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/40',
  high: 'bg-rose-500/20 text-rose-300 border-rose-500/40',
  medium: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  low: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
};

export const LiveMonitorPage: React.FC = () => {
  const { user } = useAuth();
  const isAdmin = user?.role === 'admin';

  const [ifacesInfo, setIfacesInfo] = useState<LiveInterfacesResponse | null>(null);
  const [status, setStatus] = useState<LiveStatusResponse | null>(null);
  const [mode, setMode] = useState<'replay' | 'live'>('replay');
  const [selectedIface, setSelectedIface] = useState('');
  const [selectedReplay, setSelectedReplay] = useState('');
  const [rateFps, setRateFps] = useState(10);
  const [loopReplay, setLoopReplay] = useState(false);
  const [wsConnected, setWsConnected] = useState(false);
  const [alertFeed, setAlertFeed] = useState<WsAlertFeedItem[]>([]);
  const [selectedFlow, setSelectedFlow] = useState<LiveFlowEvent | null>(null);
  const [liveShap, setLiveShap] = useState<FlowShapResponse | null>(null);
  const [liveShapLoading, setLiveShapLoading] = useState(false);
  const [liveShapError, setLiveShapError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  useEffect(() => {
    setLiveShap(null);
    setLiveShapError(null);
    setLiveShapLoading(false);
  }, [selectedFlow?.event_id, selectedFlow?.timestamp]);

  const handleLiveShap = async () => {
    if (!selectedFlow?.event_id) return;
    setLiveShapLoading(true);
    setLiveShapError(null);
    const { data, error } = await apiClient.POST('/api/live/flows/{event_id}/shap', {
      params: { path: { event_id: selectedFlow.event_id } },
    });
    setLiveShapLoading(false);
    if (error || !data) {
      setLiveShapError('Flow evicted from recent live buffer or SHAP failed.');
      return;
    }
    setLiveShap(data);
  };
  const wsRef = useRef<WebSocket | null>(null);

  const loadMetadata = useCallback(async () => {
    const [ifResp, stResp] = await Promise.all([
      apiClient.GET('/api/live/interfaces'),
      apiClient.GET('/api/live/status'),
    ]);
    if (ifResp.data) {
      setIfacesInfo(ifResp.data);
      if (!selectedIface && ifResp.data.interfaces.length > 0) {
        const preferred =
          ifResp.data.interfaces.find(
            (i) =>
              i.is_up &&
              i.name !== 'lo' &&
              !i.name.toLowerCase().includes('loopback') &&
              !(i.label || '').toLowerCase().includes('loopback')
          ) || ifResp.data.interfaces[0];
        setSelectedIface(preferred.name);
      }
      if (ifResp.data.replay_sources.length > 0) {
        setSelectedReplay((prev) => prev || ifResp.data.replay_sources[0].id);
      }
    }
    if (stResp.data) setStatus(stResp.data);
  }, [selectedIface]);

  useEffect(() => {
    void loadMetadata();
  }, [loadMetadata]);

  useEffect(() => {
    const token = getStoredToken();
    if (!token) return;
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${proto}//${window.location.host}/ws/live?token=${encodeURIComponent(token)}`;
    const ws = new WebSocket(wsUrl);
    wsRef.current = ws;

    ws.onopen = () => setWsConnected(true);
    ws.onclose = () => setWsConnected(false);
    ws.onmessage = (evt) => {
      try {
        const msg = JSON.parse(evt.data);
        if (msg.type === 'status' && msg.data) {
          setStatus(msg.data as LiveStatusResponse);
        } else if (msg.type === 'flow_batch' && msg.data) {
          if (msg.data.status) setStatus(msg.data.status as LiveStatusResponse);
          if (Array.isArray(msg.data.alerts) && msg.data.alerts.length > 0) {
            setAlertFeed((prev) => {
              const incoming = msg.data.alerts as WsAlertFeedItem[];
              const byId = new Map<string, WsAlertFeedItem>();
              for (const item of [...incoming, ...prev]) {
                if (!byId.has(item.id)) byId.set(item.id, item);
              }
              return Array.from(byId.values()).slice(0, 30);
            });
          }
        }
      } catch {
        // Ignore malformed WS message
      }
    };

    return () => {
      ws.close();
      wsRef.current = null;
    };
  }, []);

  const handleStart = async () => {
    setActionError(null);
    const { data, error } = await apiClient.POST('/api/live/start', {
      body: {
        mode,
        interface: mode === 'live' ? selectedIface : null,
        replay_source: mode === 'replay' ? selectedReplay : null,
        rate_fps: rateFps,
        loop: loopReplay,
      },
    });
    if (error || !data) {
      setActionError('Failed to start capture/replay (requires admin role).');
      return;
    }
    setStatus(data);
  };

  const handleStop = async () => {
    setActionError(null);
    const { data, error } = await apiClient.POST('/api/live/stop');
    if (error || !data) {
      setActionError('Failed to stop capture.');
      return;
    }
    setStatus(data);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-white">Live Monitor &amp; Replay</h1>
          <p className="text-sm text-slate-400">
            Real-time micro-batched detection via the canonical CNN-BiGRU-Attention pipeline.
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs">
          <span
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full border ${
              wsConnected
                ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                : 'bg-slate-800 text-slate-400 border-slate-700'
            }`}
          >
            <Radio className="w-3.5 h-3.5" />
            WS {wsConnected ? 'Connected' : 'Disconnected'}
          </span>
          <span
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full border ${
              status?.running
                ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30'
                : 'bg-slate-800 text-slate-400 border-slate-700'
            }`}
          >
            {status?.running ? `Running (${status.mode})` : 'Stopped'}
          </span>
        </div>
      </div>

      {/* Controls Card */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
        <div className="flex flex-wrap items-end gap-4">
          <div>
            <label className="block text-xs text-slate-400 mb-1">Mode</label>
            <select
              value={mode}
              disabled={!isAdmin || status?.running}
              onChange={(e) => setMode(e.target.value as 'replay' | 'live')}
              className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white disabled:opacity-50"
            >
              <option value="replay">Replay Mode (unprivileged)</option>
              <option value="live">Live Interface Capture (privileged)</option>
            </select>
          </div>

          {mode === 'live' ? (
            <div className="min-w-52">
              <label className="block text-xs text-slate-400 mb-1">Network Interface</label>
              <select
                value={selectedIface}
                disabled={!isAdmin || status?.running}
                onChange={(e) => setSelectedIface(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white disabled:opacity-50"
              >
                {(ifacesInfo?.interfaces ?? []).map((iface) => (
                  <option key={iface.name} value={iface.name}>
                    {iface.label || iface.name} ({iface.is_up ? 'UP' : 'DOWN'})
                  </option>
                ))}
              </select>
            </div>
          ) : (
            <>
              <div className="min-w-64">
                <label className="block text-xs text-slate-400 mb-1">Replay Source</label>
                <select
                  value={selectedReplay}
                  disabled={!isAdmin || status?.running}
                  onChange={(e) => setSelectedReplay(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white disabled:opacity-50"
                >
                  {(ifacesInfo?.replay_sources ?? []).map((src) => (
                    <option key={src.id} value={src.id}>
                      {src.label}
                    </option>
                  ))}
                </select>
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">Rate (flows/s)</label>
                <input
                  type="number"
                  min={1}
                  max={200}
                  value={rateFps}
                  disabled={!isAdmin || status?.running}
                  onChange={(e) => setRateFps(Number(e.target.value) || 10)}
                  className="w-24 px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white disabled:opacity-50"
                />
              </div>
              <label className="inline-flex items-center gap-2 text-xs text-slate-300 pb-2.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={loopReplay}
                  disabled={!isAdmin || status?.running}
                  onChange={(e) => setLoopReplay(e.target.checked)}
                />
                Loop replay
              </label>
            </>
          )}

          <div className="flex gap-2 ml-auto">
            {isAdmin ? (
              status?.running ? (
                <button
                  onClick={() => void handleStop()}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-rose-500 hover:bg-rose-400 text-white font-semibold text-sm cursor-pointer"
                >
                  <Square className="w-4 h-4" />
                  Stop
                </button>
              ) : (
                <button
                  onClick={() => void handleStart()}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-sm cursor-pointer"
                >
                  <Play className="w-4 h-4" />
                  Start {mode === 'replay' ? 'Replay' : 'Capture'}
                </button>
              )
            ) : (
              <span className="text-xs text-amber-300 border border-amber-700/50 bg-amber-950/40 rounded-lg px-3 py-2">
                Admin role required to start/stop live capture
              </span>
            )}
          </div>
        </div>

        {ifacesInfo && mode === 'live' && !ifacesInfo.can_capture_live && (
          <div className="text-xs text-amber-300 bg-amber-950/40 border border-amber-700/50 rounded-lg px-3 py-2">
            {ifacesInfo.privilege_note}
          </div>
        )}

        {(actionError || status?.last_error) && (
          <div className="text-xs text-red-200 bg-red-950/50 border border-red-700/60 rounded-lg px-3 py-2">
            {actionError || status?.last_error}
          </div>
        )}
      </div>

      {/* Drift Warning */}
      {status?.drift_warning && (
        <div
          className={`rounded-xl border p-4 text-xs flex items-start gap-2.5 ${
            status.drift_warning.high_drift
              ? 'border-amber-600/70 bg-amber-950/40 text-amber-100'
              : 'border-slate-700 bg-slate-900/70 text-slate-300'
          }`}
        >
          <AlertTriangle
            className={`w-4 h-4 shrink-0 mt-0.5 ${
              status.drift_warning.high_drift ? 'text-amber-400' : 'text-cyan-400'
            }`}
          />
          <div>
            <div className="font-semibold">
              {status.drift_warning.high_drift
                ? 'Live Feature Drift Warning'
                : 'Live Feature Drift Status'}
            </div>
            <div>{status.drift_warning.message}</div>
          </div>
        </div>
      )}

      {/* KPI Cards */}
      <div className="grid grid-cols-3 gap-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs text-slate-400">Current Throughput</div>
          <div className="text-2xl font-mono font-semibold text-cyan-300 mt-1">
            {(status?.current_fps ?? 0).toFixed(1)} flows/s
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs text-slate-400">Processed Flows</div>
          <div className="text-2xl font-mono font-semibold text-white mt-1">
            {(status?.total_flows_processed ?? 0).toLocaleString()}
          </div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="text-xs text-slate-400">Flagged Flows</div>
          <div className="text-2xl font-mono font-semibold text-rose-400 mt-1">
            {(status?.total_flagged_flows ?? 0).toLocaleString()}
          </div>
        </div>
      </div>

      {/* Chart + Live Alert Feed */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 rounded-xl border border-slate-800 bg-slate-900/70 p-5">
          <h2 className="text-sm font-semibold text-white mb-3">Flows Per Second</h2>
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={status?.fps_history ?? []}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis
                  dataKey="timestamp"
                  stroke="#94a3b8"
                  fontSize={10}
                  tickFormatter={(v: string) => v.slice(11, 19)}
                />
                <YAxis stroke="#94a3b8" fontSize={11} />
                <Tooltip
                  contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: '12px' }}
                />
                <Area
                  type="monotone"
                  dataKey="flows_per_sec"
                  name="Flows/s"
                  stroke="#22d3ee"
                  fill="#06b6d4"
                  fillOpacity={0.25}
                />
                <Area
                  type="monotone"
                  dataKey="flagged_per_sec"
                  name="Flagged/s"
                  stroke="#f43f5e"
                  fill="#f43f5e"
                  fillOpacity={0.35}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 flex flex-col">
          <h2 className="text-sm font-semibold text-white mb-3">Live Alert Feed</h2>
          <div className="flex-1 space-y-2 max-h-56 overflow-y-auto pr-1">
            {alertFeed.length === 0 ? (
              <div className="text-xs text-slate-400 py-8 text-center">
                No alerts emitted yet in this session.
              </div>
            ) : (
              alertFeed.map((a) => (
                <div key={a.id} className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 text-xs space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-semibold text-white">{a.predicted_class}</span>
                    <span
                      className={`px-1.5 py-0.5 rounded border text-[10px] uppercase ${
                        SEVERITY_BADGE[a.severity] || 'bg-slate-800 text-slate-300 border-slate-700'
                      }`}
                    >
                      {a.severity}
                    </span>
                  </div>
                  <div className="font-mono text-slate-400 text-[11px]">
                    {a.source_ip || 'unknown'} → {a.destination_ip || 'unknown'} ({a.flow_count} flows)
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* Live Flow Table */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <div className="px-5 py-3 border-b border-slate-800 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-white">Recent Live Flows</h2>
          <span className="text-xs text-slate-400">
            Click a flow to inspect attribution or run KernelSHAP
          </span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="bg-slate-950/70 text-slate-400 uppercase">
              <tr>
                <th className="px-4 py-2">Time</th>
                <th className="px-4 py-2">Source</th>
                <th className="px-4 py-2">Destination</th>
                <th className="px-4 py-2">Predicted Class</th>
                <th className="px-4 py-2 text-right">Attack Score</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(status?.recent_flows ?? []).length === 0 ? (
                <tr>
                  <td colSpan={5} className="px-4 py-8 text-center text-slate-400">
                    Start Replay or Live Capture to stream flows.
                  </td>
                </tr>
              ) : (
                (status?.recent_flows ?? []).slice(0, 30).map((f, idx) => (
                  <tr
                    key={idx}
                    onClick={() => setSelectedFlow(f)}
                    className="hover:bg-slate-800/40 cursor-pointer"
                  >
                    <td className="px-4 py-2 font-mono text-slate-400">
                      {f.timestamp ? f.timestamp.slice(11, 19) : '-'}
                    </td>
                    <td className="px-4 py-2 font-mono text-slate-200">
                      {f.source_ip || '-'}
                      {f.source_port ? `:${f.source_port}` : ''}
                    </td>
                    <td className="px-4 py-2 font-mono text-slate-300">
                      {f.destination_ip || '-'}
                      {f.destination_port ? `:${f.destination_port}` : ''}
                    </td>
                    <td className="px-4 py-2">
                      <span
                        className={`px-2 py-0.5 rounded border ${
                          f.flagged
                            ? 'bg-rose-500/15 text-rose-300 border-rose-500/30'
                            : 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30'
                        }`}
                      >
                        {f.predicted_class}
                      </span>
                    </td>
                    <td className="px-4 py-2 text-right font-mono text-amber-300">
                      {(f.attack_score * 100).toFixed(2)}%
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Live Flow Attribution Drawer */}
      {selectedFlow && (
        <div className="fixed inset-0 z-50 bg-black/60 flex justify-end" onClick={() => setSelectedFlow(null)}>
          <div
            className="w-full max-w-md bg-slate-900 border-l border-slate-800 h-full overflow-y-auto p-6 space-y-4"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <div>
                <h3 className="text-base font-semibold text-white">{selectedFlow.predicted_class}</h3>
                <p className="text-xs text-slate-400 font-mono">
                  Attack score: {(selectedFlow.attack_score * 100).toFixed(2)}%
                </p>
              </div>
              <button
                onClick={() => setSelectedFlow(null)}
                className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-400 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="flex items-center justify-between gap-2">
              <h4 className="text-sm font-semibold text-white">
                {liveShap
                  ? liveShap.method
                  : (selectedFlow.attribution_method || 'Feature attribution')}
              </h4>
              {selectedFlow.event_id && (
                <button
                  type="button"
                  disabled={liveShapLoading}
                  onClick={() => void handleLiveShap()}
                  className="px-2.5 py-1 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-xs text-cyan-200 disabled:opacity-50 cursor-pointer"
                >
                  {liveShapLoading ? 'Computing...' : liveShap ? 'Recompute SHAP' : 'Run KernelSHAP'}
                </button>
              )}
            </div>
            {liveShapError && (
              <div className="text-xs text-red-200 bg-red-950/50 border border-red-700/60 rounded-lg px-3 py-2">
                {liveShapError}
              </div>
            )}
            {liveShap ? (
              <>
                <div className="grid grid-cols-3 gap-2 text-xs font-mono">
                  <div className="p-2 rounded bg-slate-950 border border-slate-800">
                    <div className="text-slate-400 font-sans">Base E[f]</div>
                    <div className="text-slate-200">{liveShap.base_value.toFixed(4)}</div>
                  </div>
                  <div className="p-2 rounded bg-slate-950 border border-slate-800">
                    <div className="text-slate-400 font-sans">SHAP Sum</div>
                    <div className="text-cyan-300">
                      {liveShap.shap_sum >= 0 ? '+' : ''}
                      {liveShap.shap_sum.toFixed(4)}
                    </div>
                  </div>
                  <div className="p-2 rounded bg-slate-950 border border-slate-800">
                    <div className="text-slate-400 font-sans">Prob</div>
                    <div className="text-white">{(liveShap.predicted_probability * 100).toFixed(1)}%</div>
                  </div>
                </div>
                <div className="h-60">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart data={liveShap.contributions.slice(0, 10)} layout="vertical" margin={{ left: 20 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                      <XAxis type="number" stroke="#94a3b8" fontSize={11} />
                      <YAxis type="category" dataKey="feature" stroke="#cbd5e1" fontSize={10} width={140} />
                      <Tooltip
                        contentStyle={{ backgroundColor: '#0f172a', borderColor: '#334155', fontSize: '12px' }}
                      />
                      <Bar dataKey="attribution" radius={[0, 4, 4, 0]}>
                        {liveShap.contributions.slice(0, 10).map((entry) => (
                          <Cell
                            key={entry.feature}
                            fill={entry.attribution >= 0 ? '#f43f5e' : '#22d3ee'}
                          />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </>
            ) : selectedFlow.top_features && selectedFlow.top_features.length > 0 ? (
              <div className="h-52">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={selectedFlow.top_features} layout="vertical" margin={{ left: 20 }}>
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
              <div className="text-xs text-slate-400">
                No batch attribution (BENIGN flow). Click &quot;Run KernelSHAP&quot; above to inspect.
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
