import { useMemo, useState } from 'react';
import { ArrowUpDown, Search, ShieldAlert, X } from 'lucide-react';
import type { AnalyzedLogEvent, ThreatSeverity } from '../types/security';

interface SecurityEventsTableProps {
  events: AnalyzedLogEvent[];
  selectedIpFilter: string | null;
  onClearIpFilter: () => void;
  onAnalyzeThreat: (event: AnalyzedLogEvent) => void;
  activeEventId: string | null;
}

type SeverityFilter = 'Flagged' | 'All' | ThreatSeverity;
type SortField = 'timestamp' | 'anomalyScore' | 'bytesTransferred' | 'bytesZScore';

function getSeverityStyles(severity: ThreatSeverity) {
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

export function SecurityEventsTable({
  events,
  selectedIpFilter,
  onClearIpFilter,
  onAnalyzeThreat,
  activeEventId,
}: SecurityEventsTableProps) {
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('All');
  const [sortField, setSortField] = useState<SortField>('anomalyScore');
  const [sortDesc, setSortDesc] = useState(true);

  const flaggedCount = useMemo(
    () => events.filter((e) => e.isFlagged).length,
    [events],
  );

  const filteredEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();

    return events
      .filter((ev) => {
        if (selectedIpFilter && ev.sourceIp !== selectedIpFilter) {
          return false;
        }
        if (severityFilter === 'Flagged' && !ev.isFlagged) {
          return false;
        }
        if (
          severityFilter !== 'All' &&
          severityFilter !== 'Flagged' &&
          ev.severity !== severityFilter
        ) {
          return false;
        }
        if (!q) return true;
        return (
          ev.sourceIp.toLowerCase().includes(q) ||
          String(ev.destinationPort).includes(q) ||
          String(ev.statusCode).includes(q) ||
          ev.classification.toLowerCase().includes(q) ||
          ev.mitreId.toLowerCase().includes(q) ||
          ev.timestamp.toLowerCase().includes(q)
        );
      })
      .sort((a, b) => {
        const dir = sortDesc ? -1 : 1;
        if (sortField === 'timestamp') {
          return (a.epochMs - b.epochMs) * dir;
        }
        if (sortField === 'bytesTransferred') {
          return (a.bytesTransferred - b.bytesTransferred) * dir;
        }
        if (sortField === 'bytesZScore') {
          return (Math.abs(a.bytesZScore) - Math.abs(b.bytesZScore)) * dir;
        }
        return (a.anomalyScore - b.anomalyScore) * dir;
      });
  }, [events, searchQuery, severityFilter, selectedIpFilter, sortField, sortDesc]);

  const toggleSort = (field: SortField) => {
    if (sortField === field) {
      setSortDesc((prev) => !prev);
    } else {
      setSortField(field);
      setSortDesc(true);
    }
  };

  const resetFilters = () => {
    setSearchQuery('');
    setSeverityFilter('All');
    onClearIpFilter();
  };

  const filterButtons: { key: SeverityFilter; label: string }[] = [
    { key: 'All', label: `All (${events.length})` },
    { key: 'Flagged', label: `Flagged (${flaggedCount})` },
    { key: 'Critical', label: 'Critical' },
    { key: 'High', label: 'High' },
    { key: 'Medium', label: 'Medium' },
    { key: 'Normal', label: 'Normal' },
  ];

  return (
    <section
      id="security-events"
      aria-label="Security Events Telemetry Table"
      className="rounded-xl border border-slate-800/90 bg-[#0B111C]"
    >
      {/* Table Header & Controls */}
      <div className="flex flex-col gap-4 border-b border-slate-800/80 p-5 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <h2 className="font-display text-base font-semibold text-slate-100">
            Security Events &amp; Anomaly Ledger
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">
            Showing {filteredEvents.length} of {events.length} scored telemetry records · Click Analyze Threat for MITRE triage &amp; CISO remediation
          </p>
        </div>

        <div className="flex flex-col gap-3 sm:flex-row sm:items-center">
          {selectedIpFilter && (
            <button
              type="button"
              onClick={onClearIpFilter}
              className="inline-flex min-h-[38px] items-center gap-1.5 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 font-mono text-xs text-cyan-200 hover:bg-cyan-500/25 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <span>IP: {selectedIpFilter}</span>
              <X className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          )}

          {/* Search Input */}
          <div className="relative min-w-[230px]">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-500"
              aria-hidden="true"
            />
            <input
              type="search"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search IP, port, MITRE, status..."
              aria-label="Search security events"
              className="h-[38px] w-full rounded-lg border border-slate-800 bg-[#070B12] pl-9 pr-3 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500/60 focus:outline-none focus:ring-1 focus:ring-cyan-500/40"
            />
          </div>
        </div>
      </div>

      {/* Segmented Severity Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/70 bg-[#080D16] px-5 py-2.5">
        <div
          role="group"
          aria-label="Filter events by severity"
          className="flex flex-wrap items-center gap-1.5"
        >
          {filterButtons.map((btn) => {
            const isActive = severityFilter === btn.key;
            return (
              <button
                key={btn.key}
                type="button"
                onClick={() => setSeverityFilter(btn.key)}
                className={`min-h-[32px] rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
                  isActive
                    ? 'bg-slate-800 text-slate-50'
                    : 'text-slate-400 hover:bg-slate-800/50 hover:text-slate-200'
                }`}
              >
                {btn.label}
              </button>
            );
          })}
        </div>

        <span className="font-mono text-[11px] text-slate-500 tabular-nums">
          Sorted by {sortField} ({sortDesc ? 'desc' : 'asc'})
        </span>
      </div>

      {/* Data Table */}
      <div className="overflow-x-auto">
        {events.length === 0 ? (
          <div className="flex flex-col items-center justify-center px-6 py-16 text-center">
            <p className="text-sm font-medium text-slate-200">
              Awaiting security telemetry
            </p>
            <p className="mt-1 max-w-md text-xs text-slate-400">
              Enter a remote CSV/JSON log URL, upload a local .csv file, or load a sample dataset above to calculate anomaly scores and inspect events here.
            </p>
          </div>
        ) : filteredEvents.length === 0 ? (
          <div className="flex flex-col items-center justify-center px-6 py-14 text-center">
            <p className="text-sm font-medium text-slate-200">
              No telemetry events match the active filters
            </p>
            <p className="mt-1 text-xs text-slate-400">
              Adjust your search query or clear the severity/IP filter to inspect all records.
            </p>
            <button
              type="button"
              onClick={resetFilters}
              className="mt-4 min-h-[38px] rounded-lg border border-slate-700 bg-slate-800 px-4 py-2 text-xs font-medium text-slate-100 hover:bg-slate-700 cursor-pointer"
            >
              Reset Filters
            </button>
          </div>
        ) : (
          <table className="w-full border-collapse text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800/80 text-[11px] font-medium text-slate-400">
                <th className="px-5 py-3">
                  <button
                    type="button"
                    onClick={() => toggleSort('timestamp')}
                    className="inline-flex items-center gap-1 hover:text-slate-200 cursor-pointer"
                  >
                    <span>Timestamp</span>
                    <ArrowUpDown className="h-3 w-3" aria-hidden="true" />
                  </button>
                </th>
                <th className="px-4 py-3">Source IP</th>
                <th className="px-4 py-3 text-right">Port</th>
                <th className="px-4 py-3 text-right">Status</th>
                <th className="px-4 py-3 text-right">
                  <button
                    type="button"
                    onClick={() => toggleSort('bytesTransferred')}
                    className="inline-flex items-center gap-1 hover:text-slate-200 cursor-pointer"
                  >
                    <span>Bytes</span>
                    <ArrowUpDown className="h-3 w-3" aria-hidden="true" />
                  </button>
                </th>
                <th className="px-4 py-3 text-right">
                  <button
                    type="button"
                    onClick={() => toggleSort('bytesZScore')}
                    className="inline-flex items-center gap-1 hover:text-slate-200 cursor-pointer"
                  >
                    <span>Z-Score</span>
                    <ArrowUpDown className="h-3 w-3" aria-hidden="true" />
                  </button>
                </th>
                <th className="px-4 py-3">Severity &amp; Vector</th>
                <th className="px-4 py-3 text-right">
                  <button
                    type="button"
                    onClick={() => toggleSort('anomalyScore')}
                    className="inline-flex items-center gap-1 hover:text-slate-200 cursor-pointer"
                  >
                    <span>Risk</span>
                    <ArrowUpDown className="h-3 w-3" aria-hidden="true" />
                  </button>
                </th>
                <th className="px-5 py-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {filteredEvents.map((ev) => {
                const isSelected = activeEventId === ev.id;
                const severityColor = getSeverityStyles(ev.severity);

                return (
                  <tr
                    key={ev.id}
                    className={`transition-colors ${
                      isSelected
                        ? 'bg-cyan-500/10'
                        : ev.isFlagged
                          ? 'bg-red-500/[0.03] hover:bg-slate-800/50'
                          : 'hover:bg-slate-800/35'
                    }`}
                  >
                    <td className="px-5 py-3 font-mono text-slate-300 tabular-nums whitespace-nowrap">
                      {ev.timestamp.replace('T', ' ').replace('Z', '')}
                    </td>
                    <td className="px-4 py-3 font-mono font-medium text-slate-100 tabular-nums whitespace-nowrap">
                      {ev.sourceIp}
                    </td>
                    <td className="px-4 py-3 text-right font-mono text-slate-300 tabular-nums">
                      {ev.destinationPort}
                    </td>
                    <td
                      className={`px-4 py-3 text-right font-mono font-medium tabular-nums ${
                        ev.statusCode >= 500
                          ? 'text-red-400'
                          : ev.statusCode >= 400
                            ? 'text-amber-400'
                            : 'text-slate-300'
                      }`}
                    >
                      {ev.statusCode}
                    </td>
                    <td className="px-4 py-3 text-right font-mono text-slate-300 tabular-nums whitespace-nowrap">
                      {ev.bytesTransferred.toLocaleString()} B
                    </td>
                    <td
                      className={`px-4 py-3 text-right font-mono tabular-nums whitespace-nowrap ${
                        Math.abs(ev.bytesZScore) >= 2
                          ? 'font-semibold text-amber-400'
                          : 'text-slate-400'
                      }`}
                    >
                      {ev.bytesZScore >= 0 ? '+' : ''}
                      {ev.bytesZScore.toFixed(2)}σ
                    </td>
                    <td className="px-4 py-3 min-w-[210px]">
                      <div className="flex items-center gap-2">
                        <span className={`font-semibold whitespace-nowrap ${severityColor}`}>
                          {ev.severity}
                        </span>
                        <span className="text-slate-600" aria-hidden="true">
                          ·
                        </span>
                        <span className="truncate text-slate-300 max-w-[220px]" title={ev.classification}>
                          {ev.classification}
                        </span>
                      </div>
                    </td>
                    <td className="px-4 py-3 text-right font-mono font-semibold text-slate-100 tabular-nums">
                      {ev.anomalyScore}
                    </td>
                    <td className="px-5 py-3 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => onAnalyzeThreat(ev)}
                        className={`inline-flex min-h-[34px] items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
                          ev.isFlagged
                            ? 'border-amber-500/40 bg-amber-500/15 text-amber-200 hover:bg-amber-500/25'
                            : 'border-slate-700 bg-slate-800/70 text-slate-300 hover:bg-slate-700 hover:text-slate-100'
                        }`}
                      >
                        <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
                        <span>Analyze Threat</span>
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}
