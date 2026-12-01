import { ShieldCheck, Upload } from 'lucide-react';

interface HeaderProps {
  onTriggerUpload: () => void;
}

export function Header({ onTriggerUpload }: HeaderProps) {
  return (
    <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#070B12]/95 backdrop-blur-md">
      <div className="mx-auto flex max-w-[1440px] items-center justify-between gap-6 px-4 py-3.5 sm:px-6 lg:px-8">
        {/* Brand & Architect Attribution */}
        <div className="flex min-w-0 items-center gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-cyan-500/30 bg-cyan-500/10 text-cyan-400">
            <ShieldCheck className="h-5 w-5" aria-hidden="true" />
          </div>
          <div className="min-w-0">
            <div className="flex items-baseline gap-2.5 truncate">
              <span className="font-display text-base font-bold tracking-tight text-slate-50 sm:text-lg whitespace-nowrap shrink-0">
                CyberPulse AI
              </span>
              <span
                className="hidden text-slate-600 lg:inline"
                aria-hidden="true"
              >
                |
              </span>
              <span className="hidden truncate text-xs font-medium text-slate-400 lg:inline">
                Architected by Muhayimana Samuel (CISO &amp; Full-Stack Security Engineer)
              </span>
            </div>
            <p className="truncate text-[11px] text-slate-400 lg:hidden">
              Architected by Muhayimana Samuel · CISO &amp; Security Engineer
            </p>
          </div>
        </div>

        {/* Navigation Links */}
        <nav
          aria-label="Primary sections"
          className="hidden items-center gap-6 text-sm font-medium text-slate-400 md:flex"
        >
          <a
            href="#overview"
            className="whitespace-nowrap shrink-0 transition-colors hover:text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 rounded"
          >
            Overview
          </a>
          <a
            href="#telemetry-charts"
            className="whitespace-nowrap shrink-0 transition-colors hover:text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 rounded"
          >
            Telemetry Charts
          </a>
          <a
            href="#security-events"
            className="whitespace-nowrap shrink-0 transition-colors hover:text-slate-100 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 rounded"
          >
            Security Events
          </a>
        </nav>

        {/* Primary Action */}
        <div className="flex shrink-0 items-center">
          <button
            type="button"
            onClick={onTriggerUpload}
            className="inline-flex min-h-[40px] items-center gap-2 rounded-lg border border-cyan-500/40 bg-cyan-500/15 px-4 py-2 text-xs font-semibold text-cyan-200 transition-colors hover:bg-cyan-500/25 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Upload className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Upload CSV</span>
          </button>
        </div>
      </div>
    </header>
  );
}
