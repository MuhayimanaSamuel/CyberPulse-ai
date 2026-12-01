import { useMemo, useRef, useState } from 'react';
import { DatasetLoader } from './components/DatasetLoader';
import { Header } from './components/Header';
import { KpiStrip } from './components/KpiStrip';
import { SecurityEventsTable } from './components/SecurityEventsTable';
import { TelemetryCharts } from './components/TelemetryCharts';
import { ThreatTriageDrawer } from './components/ThreatTriageDrawer';
import { analyzeSecurityLogs } from './lib/anomalyEngine';
import { parseSecurityCsv, parseSecurityJson } from './lib/csvParser';
import { BUILT_IN_DATASETS } from './lib/sampleDatasets';
import type {
  AnalyzedLogEvent,
  RawLogEntry,
  SampleDatasetId,
} from './types/security';

export default function App() {
  const [activeDatasetId, setActiveDatasetId] =
    useState<SampleDatasetId>('none');
  const [activeDatasetName, setActiveDatasetName] = useState<string>(
    'No dataset loaded',
  );
  const [customFileName, setCustomFileName] = useState<string | null>(null);
  const [rawLogs, setRawLogs] = useState<RawLogEntry[]>([]);
  const [isFetchingUrl, setIsFetchingUrl] = useState(false);
  const [parseError, setParseError] = useState<string | null>(null);
  const [parseWarnings, setParseWarnings] = useState<string[]>([]);
  const [selectedIpFilter, setSelectedIpFilter] = useState<string | null>(null);
  const [triageEvent, setTriageEvent] = useState<AnalyzedLogEvent | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const summary = useMemo(
    () => analyzeSecurityLogs(rawLogs, activeDatasetName),
    [rawLogs, activeDatasetName],
  );

  const handleSelectSample = (
    id: Exclude<SampleDatasetId, 'custom' | 'none' | 'url'>,
  ) => {
    const found = BUILT_IN_DATASETS.find((d) => d.id === id);
    if (!found) return;
    setActiveDatasetId(found.id);
    setActiveDatasetName(found.name);
    setCustomFileName(null);
    setRawLogs(found.entries);
    setParseError(null);
    setParseWarnings([]);
    setSelectedIpFilter(null);
    setTriageEvent(null);
  };

  const handleUploadFile = async (file: File) => {
    if (!file.name.toLowerCase().endsWith('.csv') && file.type !== 'text/csv') {
      setParseError(
        'Unsupported file format. Please upload a .csv security log file.',
      );
      return;
    }

    try {
      const content = await file.text();
      const result = parseSecurityCsv(content);
      if (result.error) {
        setParseError(result.error);
        setParseWarnings(result.warnings);
        return;
      }

      setActiveDatasetId('custom');
      setActiveDatasetName(`Custom Upload (${file.name})`);
      setCustomFileName(file.name);
      setRawLogs(result.entries);
      setParseError(null);
      setParseWarnings(result.warnings);
      setSelectedIpFilter(null);
      setTriageEvent(null);
    } catch {
      setParseError('Failed to read the uploaded CSV file.');
    }
  };

  const handleFetchUrl = async (url: string) => {
    setIsFetchingUrl(true);
    setParseError(null);
    setParseWarnings([]);

    try {
      const response = await fetch('/api/fetch-csv-url', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
      });

      const payload = await response.json();
      if (!response.ok) {
        setParseError(payload.error ?? 'Failed to fetch telemetry from URL.');
        return;
      }

      const content = String(payload.content ?? '');
      const contentType = String(payload.contentType ?? '').toLowerCase();
      const trimmed = content.trim();
      const looksLikeJson =
        contentType.includes('application/json') ||
        trimmed.startsWith('[') ||
        trimmed.startsWith('{');

      const result = looksLikeJson
        ? parseSecurityJson(content)
        : parseSecurityCsv(content);

      if (result.error) {
        setParseError(result.error);
        setParseWarnings(result.warnings);
        return;
      }

      const finalUrl = String(payload.finalUrl ?? url);
      setActiveDatasetId('url');
      setActiveDatasetName(`Remote URL (${finalUrl})`);
      setCustomFileName(null);
      setRawLogs(result.entries);
      setParseError(null);
      setParseWarnings(result.warnings);
      setSelectedIpFilter(null);
      setTriageEvent(null);
    } catch {
      setParseError('Network error while fetching the remote telemetry URL.');
    } finally {
      setIsFetchingUrl(false);
    }
  };

  const handleClearData = () => {
    setActiveDatasetId('none');
    setActiveDatasetName('No dataset loaded');
    setCustomFileName(null);
    setRawLogs([]);
    setParseError(null);
    setParseWarnings([]);
    setSelectedIpFilter(null);
    setTriageEvent(null);
  };

  return (
    <div className="min-h-screen bg-[#070B12] text-slate-100 flex flex-col">
      <Header onTriggerUpload={() => fileInputRef.current?.click()} />

      <main className="mx-auto w-full max-w-[1440px] flex-1 space-y-6 px-4 py-6 sm:px-6 lg:px-8">
        <DatasetLoader
          activeDatasetId={activeDatasetId}
          activeDatasetName={activeDatasetName}
          customFileName={customFileName}
          hasData={rawLogs.length > 0}
          isFetchingUrl={isFetchingUrl}
          parseError={parseError}
          parseWarnings={parseWarnings}
          fileInputRef={fileInputRef}
          onSelectSample={handleSelectSample}
          onUploadFile={handleUploadFile}
          onFetchUrl={handleFetchUrl}
          onClearData={handleClearData}
        />

        <KpiStrip summary={summary} />

        <TelemetryCharts
          timeBuckets={summary.timeBuckets}
          suspiciousIps={summary.suspiciousIps}
          selectedIpFilter={selectedIpFilter}
          onSelectIpFilter={setSelectedIpFilter}
        />

        <SecurityEventsTable
          events={summary.events}
          selectedIpFilter={selectedIpFilter}
          onClearIpFilter={() => setSelectedIpFilter(null)}
          onAnalyzeThreat={(ev) => setTriageEvent(ev)}
          activeEventId={triageEvent?.id ?? null}
        />
      </main>

      <footer className="border-t border-slate-800/80 bg-[#070B12] py-5">
        <div className="mx-auto flex max-w-[1440px] flex-col items-start justify-between gap-2 px-4 text-xs text-slate-500 sm:flex-row sm:items-center sm:px-6 lg:px-8">
          <p>
            CyberPulse AI · Architected by Muhayimana Samuel (CISO &amp; Full-Stack Security Engineer)
          </p>
          <p className="font-mono tabular-nums">
            Statistical Z-Score Anomaly Detection · Pure SVG Telemetry
          </p>
        </div>
      </footer>

      <ThreatTriageDrawer
        event={triageEvent}
        summary={summary}
        onClose={() => setTriageEvent(null)}
      />
    </div>
  );
}
