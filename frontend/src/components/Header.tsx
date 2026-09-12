import React, { useState } from 'react';
import {
  Search,
  UploadCloud,
  RefreshCw,
  Zap,
  Settings,
  ExternalLink,
  Cpu,
  FileText
} from 'lucide-react';
import { ScanState } from '../types';

interface HeaderProps {
  domain: string;
  setDomain: (domain: string) => void;
  onScan: (targetDomain?: string) => void;
  scanState: ScanState;
  currentPhaseText: string;
  activeMode: 'domain' | 'pcap';
  setActiveMode: (mode: 'domain' | 'pcap') => void;
  backendOnline: boolean | null;
  checkingHealth: boolean;
  onCheckHealth: () => void;
  isSimulatedMode: boolean;
  onOpenSettings: () => void;
}

export const PRESET_DOMAINS = [
  { domain: 'gov.in', label: 'gov.in', tag: 'Standard Govt' },
  { domain: 'defense.nic.in', label: 'defense.nic.in', tag: 'PQC Military' },
  { domain: 'rbi.org.in', label: 'rbi.org.in', tag: 'BFSI Strict' },
  { domain: 'legacy-test.local', label: 'legacy-test.local', tag: 'Vulnerable' }
];

export const Header: React.FC<HeaderProps> = ({
  domain,
  setDomain,
  onScan,
  scanState,
  currentPhaseText,
  activeMode,
  setActiveMode,
  backendOnline,
  checkingHealth,
  onCheckHealth,
  isSimulatedMode,
  onOpenSettings
}) => {
  const [localInput, setLocalInput] = useState(domain);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (localInput.trim()) {
      setDomain(localInput.trim());
      onScan(localInput.trim());
    }
  };

  const handlePresetClick = (target: string) => {
    setLocalInput(target);
    setDomain(target);
    onScan(target);
  };

  const isLoading = scanState === 'SCANNING';

  return (
    <header className="aegis-header border-b border-[#1f2937] bg-[#090d16]/95 backdrop-blur-md sticky top-0 z-40 px-6 py-4 transition-colors">
      {/* 1. Top SOC Branding & Telemetry Action Bar */}
      <div className="soc-top-bar flex items-center justify-between flex-wrap gap-4 pb-3.5 mb-3 border-b border-slate-800/80">
        {/* Left: Brand Identity & Logo Placement (Zero Distortion) */}
        <div className="soc-brand-group flex items-center gap-3.5">
          <div className="logo-container h-10 w-10 shrink-0 flex items-center justify-center relative">
            <img
              src="/logo.png"
              alt="AegisCrypta Forensics Engine"
              className="h-10 w-10 shrink-0 object-contain drop-shadow-[0_0_12px_rgba(16,185,129,0.35)]"
            />
          </div>
          <div>
            <div className="soc-platform-title flex items-center gap-2.5">
              {/* impeccable-disable-next-line gradient-text */}
              <h1 className="brand-title text-xl font-extrabold tracking-wider bg-gradient-to-r from-white via-slate-200 to-slate-400 bg-clip-text text-transparent leading-none">
                AEGISCRYPTA
              </h1>
              <span className="version-tag bg-emerald-950/70 text-emerald-400 border border-emerald-500/30 text-[10px] font-mono font-semibold px-2 py-0.5 rounded-full shadow-[0_0_8px_rgba(16,185,129,0.2)]">
                v2.4 SEC-OPS
              </span>
            </div>
            <p className="soc-platform-subtitle text-xs text-slate-400 font-medium tracking-normal mt-1">
              AI-Assisted Cryptographic Posture & Mail Forensics Engine
            </p>
          </div>
        </div>

        {/* Right: Top Action & Telemetry Controls */}
        <div className="soc-telemetry-controls flex items-center gap-3 flex-wrap">
          {/* Telemetry Status Badge with Pulsing Ping Indicator */}
          <button
            type="button"
            onClick={onCheckHealth}
            disabled={checkingHealth}
            className={`status-pill-badge flex items-center gap-2 px-3 py-1.5 rounded-md border font-mono text-xs font-medium transition-all cursor-pointer ${
              backendOnline
                ? 'bg-emerald-950/40 border-emerald-500/30 text-emerald-300 hover:bg-emerald-950/60'
                : 'bg-amber-950/40 border-amber-500/30 text-amber-300 hover:bg-amber-950/60'
            }`}
            title="Click to probe backend /health status"
          >
            <span
              className={`h-2 w-2 rounded-full shrink-0 ${
                backendOnline ? 'bg-emerald-400 animate-pulse' : 'bg-amber-400'
              }`}
            />
            <span className="indicator-text">
              {checkingHealth
                ? 'Probing Backend...'
                : backendOnline
                ? 'Backend: Connected'
                : 'Backend: Standby'}
            </span>
            <RefreshCw
              size={12}
              className={`refresh-spin text-slate-400 shrink-0 ${checkingHealth ? 'spinning' : ''}`}
            />
          </button>

          {/* Cryptographic Mode Pill */}
          <div className="pqc-mode-pill flex items-center gap-1.5 text-cyan-400 border border-cyan-500/30 bg-cyan-950/50 text-[11px] font-mono px-2.5 py-1 rounded-md shadow-[0_0_8px_rgba(6,182,212,0.15)]">
            <Cpu size={12} className="text-cyan-400 shrink-0" />
            <span>PQC Ready: Active (ML-KEM / Kyber)</span>
          </div>

          {/* Global Quick Actions */}
          <div className="quick-actions-group flex items-center gap-2 border-l border-slate-800 pl-3">
            {/* Forensic Docs / API Swagger Button */}
            <a
              href="http://localhost:8000/docs"
              target="_blank"
              rel="noreferrer"
              className="docs-api-btn flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-[#161f32] hover:bg-[#1e293b] border border-[#23324d] hover:border-slate-600 text-slate-300 hover:text-white transition-all text-xs font-mono shadow-sm"
              title="Open FastAPI Swagger Interactive API Documentation"
            >
              <FileText size={13} className="text-indigo-400 shrink-0" />
              <span className="hidden sm:inline">Forensic Docs / API</span>
              <ExternalLink size={11} className="text-slate-400 shrink-0" />
            </a>

            {/* Settings Gear Button */}
            <button
              type="button"
              onClick={onOpenSettings}
              className="settings-header-btn p-1.5 rounded-md bg-[#161f32] hover:bg-[#1e293b] border border-[#23324d] hover:border-slate-600 text-slate-300 hover:text-white transition-all shadow-sm flex items-center justify-center cursor-pointer"
              title="Console Settings & Appearance"
              aria-label="Open Console Settings"
            >
              <Settings size={15} />
            </button>
          </div>
        </div>
      </div>

      {/* 2. Dual-Mode Selector & Target Probing Bar */}
      <div className="command-deck-container flex flex-col gap-2.5 pt-0.5">
        <div className="flex items-center justify-between flex-wrap gap-3">
          {/* Dual Tab Switcher */}
          <div
            className="mode-toggle-group flex items-center p-1 bg-[#0d1424] border border-[#1e293b] rounded-lg gap-1"
            role="tablist"
          >
            <button
              role="tab"
              aria-selected={activeMode === 'domain'}
              onClick={() => setActiveMode('domain')}
              className={`mode-tab-button flex items-center gap-2 px-3.5 py-1.5 text-xs font-semibold rounded-md transition-all cursor-pointer ${
                activeMode === 'domain'
                  ? 'bg-indigo-600/90 text-white shadow-[0_0_12px_rgba(79,70,229,0.35)] border border-indigo-400/30'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
              }`}
            >
              <Search size={14} className={activeMode === 'domain' ? 'text-indigo-200' : 'text-slate-400'} />
              <span>Live Active Domain Probe</span>
            </button>

            <button
              role="tab"
              aria-selected={activeMode === 'pcap'}
              onClick={() => setActiveMode('pcap')}
              className={`mode-tab-button flex items-center gap-2 px-3.5 py-1.5 text-xs font-semibold rounded-md transition-all cursor-pointer ${
                activeMode === 'pcap'
                  ? 'bg-cyan-600/90 text-white shadow-[0_0_12px_rgba(6,182,212,0.35)] border border-cyan-400/30'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
              }`}
            >
              <UploadCloud size={14} className={activeMode === 'pcap' ? 'text-cyan-200' : 'text-slate-400'} />
              <span>Passive PCAP Forensic Upload</span>
            </button>
          </div>
        </div>

        {activeMode === 'domain' ? (
          <div className="domain-input-command-wrapper flex flex-col gap-2.5">
            {/* Search Input Bar */}
            <form
              onSubmit={handleSubmit}
              className="domain-input-form flex items-center bg-[#0d1424] border border-[#1e293b] focus-within:border-indigo-500 focus-within:ring-1 focus-within:ring-indigo-500/50 rounded-lg px-3 py-1.5 transition-all shadow-inner"
            >
              <div className="input-search-prefix pr-2.5 text-slate-400 flex items-center shrink-0">
                <Search size={16} />
              </div>
              <input
                type="text"
                value={localInput}
                onChange={(e) => setLocalInput(e.target.value)}
                placeholder="Enter domain for cryptographic probe (e.g. defense.nic.in, gov.in, rbi.org.in)..."
                className="domain-command-input flex-1 bg-transparent border-none outline-none text-white font-mono text-sm py-1 placeholder:text-slate-500"
                disabled={isLoading}
                spellCheck={false}
              />
              {localInput && !isLoading && (
                <button
                  type="button"
                  onClick={() => setLocalInput('')}
                  className="clear-input-btn text-slate-400 hover:text-slate-200 px-2 text-base transition-colors cursor-pointer"
                  title="Clear input"
                >
                  &times;
                </button>
              )}
              <button
                type="submit"
                disabled={isLoading || !localInput.trim()}
                className={`run-audit-btn ml-2 px-4 py-1.5 rounded-md font-semibold text-xs flex items-center gap-2 transition-all cursor-pointer shrink-0 ${
                  isLoading
                    ? 'bg-slate-800 text-slate-400 cursor-not-allowed border border-slate-700'
                    : 'bg-indigo-600 hover:bg-indigo-500 text-white shadow-[0_0_14px_rgba(79,70,229,0.4)] border border-indigo-400/40 hover:scale-[1.01]'
                }`}
              >
                {isLoading ? (
                  <>
                    <RefreshCw size={13} className="spinning" />
                    <span className="truncate max-w-[200px] font-mono">
                      {currentPhaseText || 'Auditing Posture...'}
                    </span>
                  </>
                ) : (
                  <>
                    <Zap size={14} className="text-amber-300" />
                    <span>Run Cryptographic Audit</span>
                  </>
                )}
              </button>
            </form>

            {/* Quick Preset Demo Pills */}
            <div className="presets-wrapper flex items-center gap-2 flex-wrap text-xs">
              <span className="presets-label text-slate-400 font-mono text-[11px] font-medium uppercase tracking-wider shrink-0">
                Preset Targets:
              </span>
              <div className="presets-list flex items-center gap-2 flex-wrap">
                {PRESET_DOMAINS.map((item) => {
                  const isActive = domain === item.domain;
                  return (
                    <button
                      key={item.domain}
                      type="button"
                      onClick={() => handlePresetClick(item.domain)}
                      className={`preset-pill group flex items-center gap-1.5 px-2.5 py-1 rounded-md border font-mono text-xs transition-all cursor-pointer ${
                        isActive
                          ? 'bg-[#162035] border-indigo-500 text-indigo-300 shadow-[0_0_10px_rgba(79,70,229,0.25)]'
                          : 'bg-[#0d1424] border-[#1e293b] text-slate-300 hover:border-slate-600 hover:bg-[#131b2e] hover:text-white'
                      }`}
                      disabled={isLoading}
                    >
                      <span className="font-semibold">{item.label}</span>
                      <span
                        className={`preset-tag text-[10px] px-1.5 py-0.5 rounded font-mono ${
                          isActive
                            ? 'bg-indigo-900/60 text-indigo-200'
                            : 'bg-slate-800/80 text-slate-400 group-hover:text-slate-300'
                        }`}
                      >
                        {item.tag}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        ) : (
          <div className="pcap-mode-summary-bar p-3 rounded-lg bg-[#0d1424] border border-[#1e293b] flex items-center gap-2.5 text-xs text-slate-300 font-mono">
            <UploadCloud size={16} className="text-cyan-400 shrink-0" />
            <span>
              Passive PCAP Ingestion Mode: Upload <strong>.pcap</strong> or <strong>.pcapng</strong> network captures for offline stream reassembly, STARTTLS downgrade detection, and passive certificate forensics.
            </span>
          </div>
        )}
      </div>
    </header>
  );
};
