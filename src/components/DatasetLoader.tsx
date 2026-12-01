import { useRef, useState } from 'react';
import {
  AlertCircle,
  Database,
  Download,
  FileSpreadsheet,
  Globe,
  Loader2,
  Trash2,
  Upload,
} from 'lucide-react';
import type { SampleDatasetId } from '../types/security';
import { BUILT_IN_DATASETS } from '../lib/sampleDatasets';
import { buildSampleCsvTemplate } from '../lib/csvParser';

interface DatasetLoaderProps {
  activeDatasetId: SampleDatasetId;
  activeDatasetName: string;
  customFileName: string | null;
  hasData: boolean;
  isFetchingUrl: boolean;
  parseError: string | null;
  parseWarnings: string[];
  fileInputRef: React.RefObject<HTMLInputElement | null>;
  onSelectSample: (id: Exclude<SampleDatasetId, 'custom' | 'none' | 'url'>) => void;
  onUploadFile: (file: File) => void;
  onFetchUrl: (url: string) => void;
  onClearData: () => void;
}

export function DatasetLoader({
  activeDatasetId,
  activeDatasetName,
  customFileName,
  hasData,
  isFetchingUrl,
  parseError,
  parseWarnings,
  fileInputRef,
  onSelectSample,
  onUploadFile,
  onFetchUrl,
  onClearData,
}: DatasetLoaderProps) {
  const [isDragging, setIsDragging] = useState(false);
  const [urlInput, setUrlInput] = useState('');
  const localRef = useRef<HTMLInputElement | null>(null);
  const resolvedRef = fileInputRef ?? localRef;

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (file) {
      onUploadFile(file);
      e.target.value = '';
    }
  };

  const handleDrop = (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) {
      onUploadFile(file);
    }
  };

  const handleUrlSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!urlInput.trim() || isFetchingUrl) return;
    onFetchUrl(urlInput.trim());
  };

  const handleDownloadTemplate = () => {
    const csv = buildSampleCsvTemplate();
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'cyberpulse_telemetry_template.csv';
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <section
      aria-label="Telemetry Dataset Loader"
      className="rounded-xl border border-slate-800/90 bg-[#0B111C] p-5 sm:p-6"
    >
      {/* Top Row: Heading + Active Source + Clear Button */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-100">
            <Database className="h-4 w-4 text-cyan-400" aria-hidden="true" />
            <h2>Telemetry Ingestion</h2>
          </div>
          <span className="text-slate-600" aria-hidden="true">
            ·
          </span>
          <p className="text-xs text-slate-400">
            Active source:{' '}
            <span className="font-mono text-slate-200">
              {activeDatasetId === 'custom' && customFileName
                ? customFileName
                : activeDatasetName}
            </span>
          </p>
        </div>

        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={handleDownloadTemplate}
            className="inline-flex min-h-[36px] shrink-0 items-center justify-center gap-1.5 rounded-lg border border-slate-800 bg-[#0F1726] px-3 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:border-slate-700 hover:text-slate-100 whitespace-nowrap cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Sample CSV</span>
          </button>

          {hasData && (
            <button
              type="button"
              onClick={() => {
                setUrlInput('');
                onClearData();
              }}
              className="inline-flex min-h-[36px] shrink-0 items-center justify-center gap-1.5 rounded-lg border border-slate-800 bg-[#0F1726] px-3 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:border-red-500/40 hover:text-red-300 whitespace-nowrap cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Clear Data</span>
            </button>
          )}
        </div>
      </div>

      {/* Primary Ingestion Grid: Remote URL Input + Local CSV File Dropzone */}
      <div className="mt-4 grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Remote URL Input */}
        <form
          onSubmit={handleUrlSubmit}
          className="flex flex-col justify-between gap-2.5 rounded-lg border border-slate-800 bg-[#080D16] p-3.5"
        >
          <div className="flex items-center gap-2 text-xs font-medium text-slate-200">
            <Globe className="h-4 w-4 text-cyan-400 shrink-0" aria-hidden="true" />
            <label htmlFor="telemetry-url-input">
              Load Telemetry from Remote CSV or JSON URL
            </label>
          </div>
          <div className="flex flex-col gap-2 sm:flex-row">
            <input
              id="telemetry-url-input"
              type="url"
              value={urlInput}
              onChange={(e) => setUrlInput(e.target.value)}
              placeholder="https://example.com/security-logs.csv"
              className="h-[38px] flex-1 rounded-md border border-slate-800 bg-[#070B12] px-3 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500/60 focus:outline-none focus:ring-1 focus:ring-cyan-500/40"
            />
            <button
              type="submit"
              disabled={!urlInput.trim() || isFetchingUrl}
              className="inline-flex min-h-[38px] shrink-0 items-center justify-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/15 px-4 py-1.5 text-xs font-semibold text-cyan-100 transition-colors hover:bg-cyan-500/25 disabled:opacity-50 whitespace-nowrap cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            >
              {isFetchingUrl ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                  <span>Loading...</span>
                </>
              ) : (
                <span>Load URL</span>
              )}
            </button>
          </div>
        </form>

        {/* Local CSV Dropzone */}
        <div>
          <input
            ref={resolvedRef}
            type="file"
            accept=".csv,text/csv"
            onChange={handleFileChange}
            className="sr-only"
            aria-label="Upload custom security log CSV file"
          />

          <div
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragging(true);
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={handleDrop}
            className={`flex h-full items-center justify-between gap-3 rounded-lg border border-dashed px-4 py-3.5 transition-colors ${
              isDragging
                ? 'border-cyan-400 bg-cyan-500/10'
                : 'border-slate-700/80 bg-[#080D16] hover:border-slate-600'
            }`}
          >
            <div className="flex items-center gap-3 min-w-0">
              <FileSpreadsheet
                className="h-4 w-4 shrink-0 text-slate-400"
                aria-hidden="true"
              />
              <div className="min-w-0">
                <p className="text-xs font-medium text-slate-200 truncate">
                  Upload or drop a local .csv log file
                </p>
                <p className="mt-0.5 font-mono text-[11px] text-slate-500 truncate">
                  timestamp, source_ip, destination_port, status_code, bytes_transferred
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => resolvedRef.current?.click()}
              className="inline-flex min-h-[38px] shrink-0 items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800/80 px-3.5 py-1.5 text-xs font-medium text-slate-100 transition-colors hover:bg-slate-700 whitespace-nowrap cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
            >
              <Upload className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Browse CSV</span>
            </button>
          </div>
        </div>
      </div>

      {/* Optional Sample Scenarios Bar */}
      <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-slate-800/70 pt-3.5">
        <span className="text-xs text-slate-400 mr-1">
          Optional sample datasets:
        </span>
        <div
          role="group"
          aria-label="Optional sample security telemetry presets"
          className="flex flex-wrap gap-2"
        >
          {BUILT_IN_DATASETS.map((dataset) => {
            const isActive = activeDatasetId === dataset.id;
            return (
              <button
                key={dataset.id}
                type="button"
                onClick={() => onSelectSample(dataset.id)}
                title={dataset.description}
                className={`min-h-[34px] rounded-md border px-3 py-1.5 text-left text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
                  isActive
                    ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-100'
                    : 'border-slate-800 bg-[#0F1726] text-slate-300 hover:border-slate-700 hover:text-slate-100'
                }`}
              >
                {dataset.name}
              </button>
            );
          })}
        </div>
      </div>

      {parseError && (
        <div
          role="alert"
          className="mt-4 flex items-start gap-2.5 rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-xs text-red-200"
        >
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
          <p>{parseError}</p>
        </div>
      )}

      {!parseError && parseWarnings.length > 0 && (
        <div className="mt-3 text-xs text-amber-300/90">
          Parsed with {parseWarnings.length} skipped row(s): {parseWarnings.slice(0, 2).join('; ')}
        </div>
      )}
    </section>
  );
}
