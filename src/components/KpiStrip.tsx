import type { DatasetSummary } from '../types/security';

interface KpiStripProps {
  summary: DatasetSummary;
}

function getRiskColorClasses(
  label: DatasetSummary['systemRiskLabel'],
  hasData: boolean,
) {
  if (!hasData) {
    return {
      text: 'text-slate-500',
      bar: 'bg-slate-700',
      displayLabel: 'Idle',
    };
  }
  switch (label) {
    case 'Critical':
      return {
        text: 'text-red-400',
        bar: 'bg-red-500',
        displayLabel: label,
      };
    case 'High':
      return {
        text: 'text-amber-400',
        bar: 'bg-amber-500',
        displayLabel: label,
      };
    case 'Elevated':
      return {
        text: 'text-cyan-400',
        bar: 'bg-cyan-500',
        displayLabel: label,
      };
    default:
      return {
        text: 'text-emerald-400',
        bar: 'bg-emerald-500',
        displayLabel: label,
      };
  }
}

export function KpiStrip({ summary }: KpiStripProps) {
  const hasData = summary.totalLogs > 0;
  const riskStyle = getRiskColorClasses(summary.systemRiskLabel, hasData);

  return (
    <section
      id="overview"
      aria-label="Security Telemetry Key Performance Indicators"
      className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4"
    >
      {/* KPI 1: Total Logs Analyzed */}
      <div className="rounded-xl border border-slate-800/90 bg-[#0B111C] p-5">
        <p className="text-xs font-medium text-slate-400">Total Logs Analyzed</p>
        <div className="mt-2 flex items-baseline justify-between gap-2">
          <p className="font-mono text-3xl font-semibold tracking-tight text-slate-50 tabular-nums">
            {summary.totalLogs.toLocaleString()}
          </p>
          <span className="font-mono text-xs text-slate-400 tabular-nums">
            {summary.timeSpanLabel}
          </span>
        </div>
        <p className="mt-3 text-xs text-slate-400 font-mono tabular-nums">
          {hasData
            ? `Mean payload: ${summary.meanBytes.toLocaleString()} B · σ ${summary.stdDevBytes.toLocaleString()} B`
            : 'Awaiting CSV upload or URL ingestion'}
        </p>
      </div>

      {/* KPI 2: Anomalies Flagged */}
      <div className="rounded-xl border border-slate-800/90 bg-[#0B111C] p-5">
        <p className="text-xs font-medium text-slate-400">Anomalies Flagged</p>
        <div className="mt-2 flex items-baseline justify-between gap-2">
          <p
            className={`font-mono text-3xl font-semibold tracking-tight tabular-nums ${
              !hasData
                ? 'text-slate-500'
                : summary.anomaliesFlagged > 0
                  ? 'text-amber-400'
                  : 'text-emerald-400'
            }`}
          >
            {summary.anomaliesFlagged.toLocaleString()}
          </p>
          <span className="font-mono text-xs text-slate-300 tabular-nums">
            {summary.anomalyRatePct.toFixed(1)}% of traffic
          </span>
        </div>
        <p className="mt-3 text-xs text-slate-400">
          {hasData
            ? `${summary.suspiciousIps.filter((ip) => ip.flaggedCount > 0).length} distinct source IP(s) exceeding thresholds`
            : 'Statistical Z-score engine standing by'}
        </p>
      </div>

      {/* KPI 3: Top Threat Vector */}
      <div className="rounded-xl border border-slate-800/90 bg-[#0B111C] p-5">
        <p className="text-xs font-medium text-slate-400">Top Threat Vector</p>
        <p
          className={`mt-2.5 font-display text-lg font-semibold leading-snug line-clamp-2 ${
            hasData ? 'text-slate-100' : 'text-slate-500'
          }`}
          title={summary.topThreatVector}
        >
          {summary.topThreatVector}
        </p>
        <p className="mt-3 text-xs text-slate-400">
          {!hasData
            ? 'No active telemetry source'
            : summary.anomaliesFlagged > 0
              ? 'Ranked by severity weight & frequency'
              : 'Zero hostile attack signatures found'}
        </p>
      </div>

      {/* KPI 4: System Risk Score */}
      <div className="rounded-xl border border-slate-800/90 bg-[#0B111C] p-5">
        <div className="flex items-center justify-between gap-2">
          <p className="text-xs font-medium text-slate-400">System Risk Score</p>
          <span className={`text-xs font-semibold ${riskStyle.text}`}>
            {riskStyle.displayLabel}
          </span>
        </div>
        <div className="mt-2 flex items-baseline gap-1.5">
          <p className={`font-mono text-3xl font-semibold tracking-tight tabular-nums ${riskStyle.text}`}>
            {summary.systemRiskScore}
          </p>
          <span className="font-mono text-sm text-slate-500 tabular-nums">/ 100</span>
        </div>
        <div
          className="mt-3 h-1.5 w-full overflow-hidden rounded-full bg-slate-800"
          role="progressbar"
          aria-valuenow={summary.systemRiskScore}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-label="System risk score"
        >
          <div
            className={`h-full transition-all duration-300 ${riskStyle.bar}`}
            style={{ width: `${summary.systemRiskScore}%` }}
          />
        </div>
      </div>
    </section>
  );
}
