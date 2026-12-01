import { useEffect, useState } from 'react';
import {
  Check,
  Copy,
  Loader2,
  ShieldAlert,
  Sparkles,
  X,
} from 'lucide-react';
import type {
  AnalyzedLogEvent,
  DatasetSummary,
  GeminiTriageSupplement,
} from '../types/security';
import { generateRuleBasedTriage } from '../lib/threatTriage';

interface ThreatTriageDrawerProps {
  event: AnalyzedLogEvent | null;
  summary: DatasetSummary;
  onClose: () => void;
}

function getSeverityAccent(severity: AnalyzedLogEvent['severity']) {
  switch (severity) {
    case 'Critical':
      return 'text-red-400 border-red-500/30 bg-red-500/10';
    case 'High':
      return 'text-amber-400 border-amber-500/30 bg-amber-500/10';
    case 'Medium':
      return 'text-cyan-400 border-cyan-500/30 bg-cyan-500/10';
    default:
      return 'text-emerald-400 border-emerald-500/30 bg-emerald-500/10';
  }
}

export function ThreatTriageDrawer({
  event,
  summary,
  onClose,
}: ThreatTriageDrawerProps) {
  const [copiedRule, setCopiedRule] = useState(false);
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);
  const [aiSupplement, setAiSupplement] =
    useState<GeminiTriageSupplement | null>(null);

  useEffect(() => {
    setAiSupplement(null);
    setAiError(null);
    setAiLoading(false);
    setCopiedRule(false);
  }, [event?.id]);

  useEffect(() => {
    if (!event) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [event, onClose]);

  if (!event) return null;

  const triage = generateRuleBasedTriage(event, summary);
  const ipContext = summary.suspiciousIps.find(
    (ip) => ip.sourceIp === event.sourceIp,
  );

  const handleCopySnippet = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedRule(true);
      setTimeout(() => setCopiedRule(false), 1800);
    } catch {
      // Clipboard fallback ignored if blocked in iframe
    }
  };

  const handleRunDeepAiTriage = async () => {
    setAiLoading(true);
    setAiError(null);
    try {
      const response = await fetch('/api/analyze-threat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          event,
          ipContext,
          datasetStats: {
            totalLogs: summary.totalLogs,
            meanBytes: summary.meanBytes,
            systemRiskScore: summary.systemRiskScore,
          },
        }),
      });
      const payload = await response.json();
      if (!response.ok) {
        setAiError(
          payload.error ??
            'Deep AI analysis could not be completed. Built-in rule-based triage remains active.',
        );
      } else {
        setAiSupplement(payload.analysis as GeminiTriageSupplement);
      }
    } catch {
      setAiError(
        'Network error reaching /api/analyze-threat. Built-in rule-based triage remains active.',
      );
    } finally {
      setAiLoading(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="triage-drawer-title"
      onClick={onClose}
    >
      <aside
        className="flex h-full w-full max-w-2xl flex-col border-l border-slate-800 bg-[#090E17] text-slate-100 shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Drawer Header */}
        <div className="flex items-start justify-between gap-4 border-b border-slate-800 px-6 py-5">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span
                className={`rounded px-2 py-0.5 font-semibold border ${getSeverityAccent(
                  triage.severity,
                )}`}
              >
                {triage.severity} Severity
              </span>
              <span className="text-slate-600" aria-hidden="true">
                ·
              </span>
              <span className="font-mono text-slate-300">{triage.mitreId}</span>
              <span className="text-slate-600" aria-hidden="true">
                ·
              </span>
              <span className="font-mono text-slate-400 tabular-nums">
                {triage.confidencePct}% confidence
              </span>
            </div>
            <h2
              id="triage-drawer-title"
              className="mt-2 font-display text-lg font-semibold text-slate-50"
            >
              {triage.classification}
            </h2>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close Threat Triage Drawer"
            className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-slate-800 bg-[#0F1726] text-slate-400 transition-colors hover:text-slate-100 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {/* Scrollable Content */}
        <div className="flex-1 space-y-6 overflow-y-auto px-6 py-5">
          {/* Event Telemetry Strip */}
          <div className="grid grid-cols-2 gap-3 rounded-xl border border-slate-800/80 bg-[#0D1422] p-4 sm:grid-cols-4">
            <div>
              <p className="text-[11px] text-slate-400">Source IP</p>
              <p className="mt-1 font-mono text-xs font-semibold text-slate-100 tabular-nums">
                {event.sourceIp}
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400">Dest Port</p>
              <p className="mt-1 font-mono text-xs font-semibold text-slate-100 tabular-nums">
                {event.destinationPort}
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400">Status Code</p>
              <p className="mt-1 font-mono text-xs font-semibold text-slate-100 tabular-nums">
                {event.statusCode}
              </p>
            </div>
            <div>
              <p className="text-[11px] text-slate-400">Payload Size</p>
              <p className="mt-1 font-mono text-xs font-semibold text-slate-100 tabular-nums">
                {event.bytesTransferred.toLocaleString()} B
              </p>
            </div>
          </div>

          {/* Statistical Evidence Matrix */}
          <div>
            <h3 className="text-xs font-semibold text-slate-300">
              Statistical Anomaly Evidence
            </h3>
            <div className="mt-2.5 grid grid-cols-1 gap-2.5 sm:grid-cols-2">
              {triage.statisticalEvidence.map((item) => (
                <div
                  key={item.label}
                  className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-[#0D1422] px-3.5 py-2.5"
                >
                  <div>
                    <p className="text-xs text-slate-300">{item.label}</p>
                    <p className="font-mono text-[11px] text-slate-500">
                      Threshold: {item.threshold}
                    </p>
                  </div>
                  <span
                    className={`font-mono text-xs font-semibold tabular-nums ${
                      item.elevated ? 'text-amber-400' : 'text-slate-300'
                    }`}
                  >
                    {item.value}
                  </span>
                </div>
              ))}
            </div>
          </div>

          {/* Technical Root Cause */}
          <div>
            <h3 className="text-xs font-semibold text-slate-300">
              Technical Root Cause
            </h3>
            <p className="mt-2 rounded-xl border border-slate-800/80 bg-[#0D1422] p-4 text-sm leading-relaxed text-slate-300">
              {triage.technicalRootCause}
            </p>
          </div>

          {/* Step-by-Step CISO Remediation */}
          <div>
            <h3 className="text-xs font-semibold text-slate-300">
              Step-by-Step CISO Remediation Advice
            </h3>
            <ol className="mt-2.5 space-y-2.5">
              {triage.remediationSteps.map((step, index) => (
                <li
                  key={step.phase + index}
                  className="rounded-xl border border-slate-800/80 bg-[#0D1422] p-4"
                >
                  <div className="flex items-center gap-2 text-xs">
                    <span className="font-mono font-semibold text-cyan-400 tabular-nums">
                      0{index + 1}.
                    </span>
                    <span className="font-semibold text-slate-100">
                      {step.phase}: {step.title}
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs leading-relaxed text-slate-300">
                    {step.action}
                  </p>
                </li>
              ))}
            </ol>
          </div>

          {/* Copyable Rule Snippet */}
          <div>
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-semibold text-slate-300">
                Immediate Containment / Detection Rule
              </h3>
              <button
                type="button"
                onClick={() => handleCopySnippet(triage.detectionRuleSnippet)}
                className="inline-flex items-center gap-1 text-xs font-medium text-cyan-400 hover:text-cyan-300 cursor-pointer"
              >
                {copiedRule ? (
                  <>
                    <Check className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Copy Rule</span>
                  </>
                )}
              </button>
            </div>
            <pre className="mt-2 overflow-x-auto rounded-lg border border-slate-800 bg-[#06090F] p-3.5 font-mono text-[11px] leading-relaxed text-cyan-200">
              <code>{triage.detectionRuleSnippet}</code>
            </pre>
          </div>

          {/* Server-Side Gemini AI Deep Triage Section */}
          <div className="border-t border-slate-800 pt-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-xs font-semibold text-slate-200">
                  Deep Gemini AI Incident Brief
                </h3>
                <p className="mt-0.5 text-[11px] text-slate-400">
                  Runs server-side AI correlation across event Z-scores and peer IP behavior
                </p>
              </div>
              <button
                type="button"
                onClick={handleRunDeepAiTriage}
                disabled={aiLoading}
                className="inline-flex min-h-[38px] items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-4 py-2 text-xs font-semibold text-cyan-100 transition-colors hover:bg-cyan-500/25 disabled:opacity-60 whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              >
                {aiLoading ? (
                  <>
                    <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                    <span>Analyzing...</span>
                  </>
                ) : (
                  <>
                    <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Run Deep AI Triage</span>
                  </>
                )}
              </button>
            </div>

            {aiError && (
              <div
                role="status"
                className="mt-3 rounded-lg border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200"
              >
                {aiError}
              </div>
            )}

            {aiSupplement && (
              <div className="mt-4 space-y-3 rounded-xl border border-cyan-500/30 bg-cyan-500/[0.05] p-4">
                <div>
                  <p className="text-[11px] font-semibold text-cyan-300">
                    Executive Summary
                  </p>
                  <p className="mt-1 text-xs leading-relaxed text-slate-200">
                    {aiSupplement.executiveSummary}
                  </p>
                </div>
                <div>
                  <p className="text-[11px] font-semibold text-cyan-300">
                    Attacker TTP Hypothesis
                  </p>
                  <p className="mt-1 text-xs leading-relaxed text-slate-300">
                    {aiSupplement.attackerTtpHypothesis}
                  </p>
                </div>
                <div>
                  <p className="text-[11px] font-semibold text-cyan-300">
                    AI-Recommended Containment Command
                  </p>
                  <pre className="mt-1 overflow-x-auto rounded-md border border-slate-800 bg-[#06090F] p-2.5 font-mono text-[11px] text-emerald-300">
                    <code>{aiSupplement.containmentCommand}</code>
                  </pre>
                </div>
                <div>
                  <p className="text-[11px] font-semibold text-cyan-300">
                    Incident Response Playbook
                  </p>
                  <ul className="mt-1 list-disc space-y-1 pl-4 text-xs text-slate-300">
                    {aiSupplement.recommendedPlaybookSteps.map((step, i) => (
                      <li key={i}>{step}</li>
                    ))}
                  </ul>
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Drawer Footer */}
        <div className="flex items-center justify-between border-t border-slate-800 px-6 py-3.5 text-xs text-slate-400">
          <span className="inline-flex items-center gap-1.5 font-mono">
            <ShieldAlert className="h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
            Event ID: {event.id}
          </span>
          <button
            type="button"
            onClick={onClose}
            className="min-h-[36px] rounded-lg border border-slate-700 bg-slate-800 px-4 py-1.5 text-xs font-medium text-slate-100 hover:bg-slate-700 cursor-pointer"
          >
            Close
          </button>
        </div>
      </aside>
    </div>
  );
}
