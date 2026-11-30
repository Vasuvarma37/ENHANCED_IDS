import React, { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertCircle, CheckCircle2, FileSpreadsheet, Loader2, UploadCloud } from 'lucide-react';
import {
  apiClient,
  uploadAnalysisFile,
  type AnalysisDetailResponse,
  type UploadErrorPayload,
} from '../api/client';

const ALLOWED_EXTS = ['.csv', '.pcap', '.pcapng'];

export const UploadPage: React.FC = () => {
  const navigate = useNavigate();
  const inputRef = useRef<HTMLInputElement | null>(null);

  const [dragging, setDragging] = useState(false);
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [missingCols, setMissingCols] = useState<string[]>([]);
  const [activeJob, setActiveJob] = useState<AnalysisDetailResponse | null>(null);

  const startUpload = useCallback(async (file: File) => {
    setErrorMsg(null);
    setMissingCols([]);
    setSelectedFile(file);
    setActiveJob(null);

    const lower = file.name.toLowerCase();
    if (!ALLOWED_EXTS.some((ext) => lower.endsWith(ext))) {
      setErrorMsg('Only .csv, .pcap, or .pcapng files are supported.');
      return;
    }

    setUploading(true);
    try {
      const created = await uploadAnalysisFile(file);
      const { data } = await apiClient.GET('/api/analyses/{job_id}', {
        params: { path: { job_id: created.job_id } },
      });
      if (data) setActiveJob(data);
    } catch (err) {
      const payload = err as UploadErrorPayload;
      setErrorMsg(payload.message || 'Upload failed.');
      if (payload.missingColumns && payload.missingColumns.length > 0) {
        setMissingCols(payload.missingColumns);
      }
    } finally {
      setUploading(false);
    }
  }, []);

  useEffect(() => {
    if (!activeJob) return;
    if (activeJob.status === 'completed' || activeJob.status === 'failed') {
      if (activeJob.status === 'failed') {
        setErrorMsg(activeJob.error_message || 'Background analysis failed.');
      }
      return;
    }

    const timer = window.setInterval(async () => {
      const { data } = await apiClient.GET('/api/analyses/{job_id}', {
        params: { path: { job_id: activeJob.id } },
      });
      if (data) {
        setActiveJob(data);
      }
    }, 600);

    return () => window.clearInterval(timer);
  }, [activeJob]);

  const progressPct =
    activeJob && activeJob.progress_total > 0
      ? Math.min(100, Math.round((activeJob.progress_processed / activeJob.progress_total) * 100))
      : activeJob?.status === 'completed'
        ? 100
        : 0;

  return (
    <div className="max-w-3xl mx-auto space-y-6">
      <div>
        <h1 className="text-2xl font-semibold text-white">Upload &amp; Analyse Flows</h1>
        <p className="text-sm text-slate-400 mt-1">
          Upload a CICIDS2017 flow CSV or raw packet capture (`.pcap` / `.pcapng`). PCAPs are extracted
          via Python cicflowmeter, mapped &amp; unit-aligned, checked for feature drift, and scored with
          the same CNN-BiGRU-Attention pipeline.
        </p>
      </div>

      {/* Dropzone */}
      <div
        onDragOver={(e) => {
          e.preventDefault();
          setDragging(true);
        }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => {
          e.preventDefault();
          setDragging(false);
          const f = e.dataTransfer.files?.[0];
          if (f) void startUpload(f);
        }}
        onClick={() => inputRef.current?.click()}
        className={`border-2 border-dashed rounded-xl p-10 text-center cursor-pointer transition ${
          dragging
            ? 'border-cyan-400 bg-cyan-500/10'
            : 'border-slate-700 hover:border-slate-500 bg-slate-900/60'
        }`}
      >
        <input
          ref={inputRef}
          type="file"
          accept=".csv,.pcap,.pcapng"
          className="hidden"
          onChange={(e) => {
            const f = e.target.files?.[0];
            if (f) void startUpload(f);
            e.target.value = '';
          }}
        />
        <UploadCloud className="w-10 h-10 mx-auto text-cyan-400 mb-3" />
        <p className="text-base font-medium text-white">
          Drop your `.csv`, `.pcap`, or `.pcapng` file here, or click to browse
        </p>
        <p className="text-xs text-slate-400 mt-1">
          Accepts UTF-8/Latin-1 flow CSVs or packet captures up to the configured max upload limit.
        </p>
        {selectedFile && (
          <div className="mt-4 inline-flex items-center gap-2 px-3 py-1.5 rounded-md bg-slate-800 border border-slate-700 text-xs text-slate-200">
            <FileSpreadsheet className="w-4 h-4 text-cyan-400" />
            <span>{selectedFile.name}</span>
            <span className="text-slate-400">
              ({(selectedFile.size / (1024 * 1024)).toFixed(2)} MB)
            </span>
          </div>
        )}
      </div>

      {/* Validation Error Display */}
      {errorMsg && (
        <div className="rounded-xl border border-red-700/60 bg-red-950/50 p-4 text-sm text-red-100 space-y-2">
          <div className="flex items-start gap-2.5">
            <AlertCircle className="w-5 h-5 text-red-400 shrink-0 mt-0.5" />
            <div>
              <div className="font-semibold">Validation / Processing Error</div>
              <div className="text-red-200 mt-0.5">{errorMsg}</div>
            </div>
          </div>

          {missingCols.length > 0 && (
            <div className="pt-2 border-t border-red-800/60">
              <div className="text-xs font-medium text-red-300 mb-1.5">
                Missing columns ({missingCols.length}):
              </div>
              <div className="flex flex-wrap gap-1.5 max-h-40 overflow-y-auto">
                {missingCols.map((col) => (
                  <span
                    key={col}
                    className="px-2 py-0.5 rounded bg-red-900/60 border border-red-700/60 text-xs font-mono text-red-100"
                  >
                    {col}
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Upload / Job Progress */}
      {(uploading || activeJob) && (
        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 space-y-3">
          <div className="flex items-center justify-between text-sm">
            <div className="flex items-center gap-2 font-medium text-white">
              {activeJob?.status === 'completed' ? (
                <CheckCircle2 className="w-5 h-5 text-emerald-400" />
              ) : (
                <Loader2 className="w-5 h-5 text-cyan-400 animate-spin" />
              )}
              <span>
                {uploading
                  ? 'Uploading & validating schema...'
                  : activeJob?.status === 'completed'
                    ? 'Analysis complete'
                    : `Processing (${activeJob?.status})...`}
              </span>
            </div>
            {activeJob && (
              <span className="text-xs text-slate-400 font-mono">
                {activeJob.progress_processed.toLocaleString()} /{' '}
                {activeJob.progress_total.toLocaleString()} rows ({progressPct}%)
              </span>
            )}
          </div>

          <div className="w-full h-2.5 rounded-full bg-slate-800 overflow-hidden">
            <div
              className={`h-full transition-all duration-300 ${
                activeJob?.status === 'completed' ? 'bg-emerald-500' : 'bg-cyan-500'
              }`}
              style={{ width: `${uploading ? 15 : progressPct}%` }}
            />
          </div>

          {activeJob?.status === 'completed' && (
            <div className="pt-2 flex items-center justify-between">
              <div className="text-xs text-slate-300">
                Total: <strong>{activeJob.summary?.total_rows.toLocaleString()}</strong> rows | Flagged:{' '}
                <strong className="text-rose-400">
                  {activeJob.summary?.flagged_count.toLocaleString()} ({activeJob.summary?.flagged_pct.toFixed(2)}%)
                </strong>
              </div>
              <button
                onClick={() => navigate(`/analyses/${activeJob.id}`)}
                className="px-4 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold text-xs transition cursor-pointer"
              >
                Open Results
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
};

