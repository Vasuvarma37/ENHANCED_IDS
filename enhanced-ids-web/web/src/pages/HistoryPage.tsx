import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, RefreshCw } from 'lucide-react';
import { apiClient, type AnalysisListItem } from '../api/client';

const STATUS_BADGE: Record<string, string> = {
  completed: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  processing: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
  queued: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  failed: 'bg-red-500/15 text-red-300 border-red-500/30',
};

export const HistoryPage: React.FC = () => {
  const [items, setItems] = useState<AnalysisListItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadHistory = async () => {
    setLoading(true);
    const { data, error: apiErr } = await apiClient.GET('/api/analyses', {
      params: { query: { limit: 100, offset: 0 } },
    });
    if (apiErr || !data) {
      setError('Failed to fetch analysis history.');
    } else {
      setItems(data);
      setError(null);
    }
    setLoading(false);
  };

  useEffect(() => {
    void loadHistory();
  }, []);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-semibold text-white">Analysis History</h1>
          <p className="text-sm text-slate-400">Previously uploaded flow captures and detection summaries.</p>
        </div>
        <button
          onClick={() => void loadHistory()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 cursor-pointer"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh
        </button>
      </div>

      {error && (
        <div className="rounded-lg border border-red-700/60 bg-red-950/50 px-4 py-3 text-sm text-red-200">
          {error}
        </div>
      )}

      <div className="rounded-xl border border-slate-800 bg-slate-900/70 overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-sm text-left">
            <thead className="bg-slate-900 border-b border-slate-800 text-xs uppercase text-slate-400">
              <tr>
                <th className="px-4 py-3">File</th>
                <th className="px-4 py-3">Status</th>
                <th className="px-4 py-3">Rows</th>
                <th className="px-4 py-3">Flagged</th>
                <th className="px-4 py-3">Invalid Rows</th>
                <th className="px-4 py-3">Uploaded By</th>
                <th className="px-4 py-3">Created</th>
                <th className="px-4 py-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {loading ? (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-slate-400">
                    Loading analyses...
                  </td>
                </tr>
              ) : items.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-4 py-8 text-center text-slate-400">
                    No analyses yet. Upload a CICIDS2017 CSV to start.
                  </td>
                </tr>
              ) : (
                items.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-800/40 transition">
                    <td className="px-4 py-3 font-medium text-white">{item.original_filename}</td>
                    <td className="px-4 py-3">
                      <span
                        className={`inline-block px-2 py-0.5 rounded-full text-xs border ${
                          STATUS_BADGE[item.status] || 'bg-slate-800 text-slate-300 border-slate-700'
                        }`}
                      >
                        {item.status}
                      </span>
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {(item.total_rows || item.progress_total).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 font-mono text-rose-300">
                      {item.flagged_count.toLocaleString()}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-400">
                      {item.invalid_value_rows.toLocaleString()}
                    </td>
                    <td className="px-4 py-3 text-slate-300">{item.created_by}</td>
                    <td className="px-4 py-3 text-xs text-slate-400">
                      {new Date(item.created_at).toLocaleString()}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <Link
                        to={`/analyses/${item.id}`}
                        className="inline-flex items-center gap-1 text-xs text-cyan-400 hover:text-cyan-300 font-medium"
                      >
                        View <ArrowRight className="w-3.5 h-3.5" />
                      </Link>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};

