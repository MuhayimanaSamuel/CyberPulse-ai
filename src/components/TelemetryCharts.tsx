import { useState } from 'react';
import type { SuspiciousIpSummary, TimeBucket } from '../types/security';

interface TelemetryChartsProps {
  timeBuckets: TimeBucket[];
  suspiciousIps: SuspiciousIpSummary[];
  selectedIpFilter: string | null;
  onSelectIpFilter: (ip: string | null) => void;
}

function getSeverityBarColor(severity: SuspiciousIpSummary['severity']): string {
  switch (severity) {
    case 'Critical':
      return 'bg-red-500';
    case 'High':
      return 'bg-amber-500';
    case 'Medium':
      return 'bg-cyan-500';
    default:
      return 'bg-emerald-500';
  }
}

function getSeverityTextColor(severity: SuspiciousIpSummary['severity']): string {
  switch (severity) {
    case 'Critical':
      return 'text-red-400';
    case 'High':
      return 'text-amber-400';
    case 'Medium':
      return 'text-cyan-400';
    default:
      return 'text-emerald-400';
  }
}

export function TelemetryCharts({
  timeBuckets,
  suspiciousIps,
  selectedIpFilter,
  onSelectIpFilter,
}: TelemetryChartsProps) {
  const [hoveredBucketIdx, setHoveredBucketIdx] = useState<number | null>(null);

  const svgWidth = 680;
  const svgHeight = 250;
  const padLeft = 40;
  const padRight = 18;
  const padTop = 20;
  const padBottom = 36;
  const plotWidth = svgWidth - padLeft - padRight;
  const plotHeight = svgHeight - padTop - padBottom;

  const maxRequests = Math.max(
    4,
    ...timeBuckets.map((b) => b.totalRequests),
  );
  const yTicks = [0, Math.ceil(maxRequests / 2), maxRequests];

  const colWidth = timeBuckets.length > 0 ? plotWidth / timeBuckets.length : plotWidth;
  const barWidth = Math.max(12, Math.min(34, colWidth * 0.56));

  const anomalyLinePoints = timeBuckets
    .map((bucket, idx) => {
      const cx = padLeft + idx * colWidth + colWidth / 2;
      const cy =
        padTop + plotHeight - (bucket.anomalies / maxRequests) * plotHeight;
      return `${cx.toFixed(1)},${cy.toFixed(1)}`;
    })
    .join(' ');

  const activeBucket =
    hoveredBucketIdx !== null ? timeBuckets[hoveredBucketIdx] : null;

  const topIps = suspiciousIps.slice(0, 6);

  return (
    <section
      id="telemetry-charts"
      aria-label="Threat Telemetry Visualizations"
      className="grid grid-cols-1 gap-5 lg:grid-cols-12"
    >
      {/* Left: Traffic Volume vs. Anomalies Over Time (SVG Bar + Line Chart) */}
      <div className="flex flex-col justify-between rounded-xl border border-slate-800/90 bg-[#0B111C] p-5 lg:col-span-7">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-100">
              Traffic Volume vs. Anomalies Over Time
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Time-bucketed request volume (bars) overlaid with flagged anomaly count (line)
            </p>
          </div>
          <div className="flex items-center gap-4 text-xs text-slate-300">
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-xs bg-cyan-500/70" aria-hidden="true" />
              Total Traffic
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-2.5 w-2.5 rounded-full bg-amber-400" aria-hidden="true" />
              Anomalies
            </span>
          </div>
        </div>

        {timeBuckets.length === 0 ? (
          <div className="my-6 flex flex-1 flex-col items-center justify-center rounded-lg border border-dashed border-slate-800 bg-[#080D16] px-6 py-16 text-center">
            <p className="text-sm font-medium text-slate-300">
              No timeline telemetry loaded
            </p>
            <p className="mt-1 max-w-sm text-xs text-slate-500">
              Load a remote log URL, upload a .csv file, or select a sample dataset above to render traffic vs. anomaly distributions.
            </p>
          </div>
        ) : (
          <>
            <div className="mt-3 flex min-h-[28px] items-center justify-between border-y border-slate-800/70 py-1.5 text-xs">
              {activeBucket ? (
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono tabular-nums text-slate-200">
                  <span>Window {activeBucket.label} UTC</span>
                  <span className="text-cyan-300">
                    Requests: {activeBucket.totalRequests}
                  </span>
                  <span
                    className={
                      activeBucket.anomalies > 0
                        ? 'text-amber-400'
                        : 'text-emerald-400'
                    }
                  >
                    Anomalies: {activeBucket.anomalies}
                  </span>
                  <span className="text-slate-400">
                    Volume: {(activeBucket.totalBytes / 1024).toFixed(1)} KB
                  </span>
                </div>
              ) : (
                <span className="text-slate-500">
                  Hover over any time interval to inspect bucket traffic and anomaly density
                </span>
              )}
            </div>

            <div className="mt-3 w-full overflow-x-auto">
              <svg
                viewBox={`0 0 ${svgWidth} ${svgHeight}`}
                className="h-auto w-full min-w-[460px] select-none"
                role="img"
                aria-label="Bar and line chart comparing traffic volume and anomalies over time"
              >
                {yTicks.map((tick) => {
                  const y = padTop + plotHeight - (tick / maxRequests) * plotHeight;
                  return (
                    <g key={tick}>
                      <line
                        x1={padLeft}
                        y1={y}
                        x2={svgWidth - padRight}
                        y2={y}
                        stroke="#1E293B"
                        strokeDasharray={tick === 0 ? undefined : '3 3'}
                        strokeWidth={1}
                      />
                      <text
                        x={padLeft - 8}
                        y={y + 4}
                        textAnchor="end"
                        fill="#64748B"
                        fontSize="11"
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {tick}
                      </text>
                    </g>
                  );
                })}

                {timeBuckets.map((bucket, idx) => {
                  const cx = padLeft + idx * colWidth + colWidth / 2;
                  const barH = (bucket.totalRequests / maxRequests) * plotHeight;
                  const barY = padTop + plotHeight - barH;
                  const isHovered = hoveredBucketIdx === idx;
                  const hasAnomaly = bucket.anomalies > 0;

                  return (
                    <g
                      key={bucket.label + idx}
                      onMouseEnter={() => setHoveredBucketIdx(idx)}
                      onMouseLeave={() => setHoveredBucketIdx(null)}
                      className="cursor-crosshair"
                    >
                      <rect
                        x={padLeft + idx * colWidth}
                        y={padTop}
                        width={colWidth}
                        height={plotHeight + padBottom}
                        fill={isHovered ? 'rgba(148, 163, 184, 0.05)' : 'transparent'}
                      />
                      <rect
                        x={cx - barWidth / 2}
                        y={barY}
                        width={barWidth}
                        height={Math.max(2, barH)}
                        rx={3}
                        fill={
                          isHovered
                            ? '#22D3EE'
                            : hasAnomaly
                              ? 'rgba(14, 116, 144, 0.78)'
                              : 'rgba(51, 65, 85, 0.75)'
                        }
                      />
                      {bucket.anomalies > 0 && (
                        <rect
                          x={cx - barWidth / 2}
                          y={
                            padTop +
                            plotHeight -
                            (bucket.anomalies / maxRequests) * plotHeight
                          }
                          width={barWidth}
                          height={Math.max(
                            2,
                            (bucket.anomalies / maxRequests) * plotHeight,
                          )}
                          rx={2}
                          fill="rgba(245, 158, 11, 0.45)"
                        />
                      )}
                      <text
                        x={cx}
                        y={svgHeight - 12}
                        textAnchor="middle"
                        fill={isHovered ? '#E2E8F0' : '#64748B'}
                        fontSize="10.5"
                        fontFamily="JetBrains Mono, monospace"
                      >
                        {bucket.label}
                      </text>
                    </g>
                  );
                })}

                {timeBuckets.length > 1 && (
                  <polyline
                    fill="none"
                    stroke="#F59E0B"
                    strokeWidth={2}
                    strokeLinejoin="round"
                    strokeLinecap="round"
                    points={anomalyLinePoints}
                    pointerEvents="none"
                  />
                )}

                {timeBuckets.map((bucket, idx) => {
                  const cx = padLeft + idx * colWidth + colWidth / 2;
                  const cy =
                    padTop + plotHeight - (bucket.anomalies / maxRequests) * plotHeight;
                  return (
                    <circle
                      key={`pt-${idx}`}
                      cx={cx}
                      cy={cy}
                      r={bucket.anomalies > 0 ? 4 : 2.5}
                      fill={bucket.anomalies > 0 ? '#EF4444' : '#334155'}
                      stroke="#0B111C"
                      strokeWidth={1.5}
                      pointerEvents="none"
                    />
                  );
                })}
              </svg>
            </div>
          </>
        )}
      </div>

      {/* Right: Top Suspicious Source IPs (Horizontal Risk Breakdown) */}
      <div className="flex flex-col rounded-xl border border-slate-800/90 bg-[#0B111C] p-5 lg:col-span-5">
        <div className="flex items-start justify-between gap-2">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-100">
              Top Source IPs by Risk Score
            </h2>
            <p className="mt-0.5 text-xs text-slate-400">
              Click any IP to filter the Security Events Table
            </p>
          </div>
          {selectedIpFilter && (
            <button
              type="button"
              onClick={() => onSelectIpFilter(null)}
              className="text-xs font-medium text-cyan-400 hover:text-cyan-300 underline underline-offset-2 whitespace-nowrap shrink-0 cursor-pointer"
            >
              Clear IP filter
            </button>
          )}
        </div>

        <div className="mt-4 flex-1 space-y-2.5">
          {topIps.length === 0 ? (
            <div className="flex h-full min-h-[210px] flex-col items-center justify-center rounded-lg border border-dashed border-slate-800 bg-[#080D16] px-5 py-10 text-center">
              <p className="text-sm font-medium text-slate-300">
                No source IPs ranked yet
              </p>
              <p className="mt-1 text-xs text-slate-500">
                Top offending or high-volume source IPs will appear automatically after ingestion.
              </p>
            </div>
          ) : (
            topIps.map((ip) => {
              const isSelected = selectedIpFilter === ip.sourceIp;
              const barColor = getSeverityBarColor(ip.severity);
              const textColor = getSeverityTextColor(ip.severity);

              return (
                <button
                  key={ip.sourceIp}
                  type="button"
                  onClick={() =>
                    onSelectIpFilter(isSelected ? null : ip.sourceIp)
                  }
                  className={`w-full rounded-lg border px-3.5 py-2.5 text-left transition-colors cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
                    isSelected
                      ? 'border-cyan-500/60 bg-cyan-500/10'
                      : 'border-slate-800/80 bg-[#080D16] hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="font-mono text-xs font-semibold text-slate-100 tabular-nums">
                        {ip.sourceIp}
                      </span>
                      <span className="text-slate-600" aria-hidden="true">
                        ·
                      </span>
                      <span className={`text-[11px] font-semibold ${textColor}`}>
                        {ip.severity}
                      </span>
                    </div>
                    <span className="font-mono text-xs font-semibold text-slate-200 tabular-nums shrink-0">
                      {ip.maxAnomalyScore} / 100
                    </span>
                  </div>

                  <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                    <div
                      className={`h-full transition-all duration-300 ${barColor}`}
                      style={{ width: `${Math.max(4, ip.maxAnomalyScore)}%` }}
                    />
                  </div>

                  <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                    <span className="truncate">{ip.primaryVector}</span>
                    <span className="font-mono tabular-nums shrink-0">
                      {ip.totalRequests} reqs · {ip.failureRatePct}% err ·{' '}
                      {ip.distinctPorts.length} port{ip.distinctPorts.length === 1 ? '' : 's'}
                    </span>
                  </div>
                </button>
              );
            })
          )}
        </div>
      </div>
    </section>
  );
}
