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
  { domain: 'defense.gov.in', label: 'defense.gov.in', tag: 'PQC Military' },
  { domain: 'rbi.org.in', label: 'rbi.org.in', tag: 'BFSI Strict' },
  { domain: 'gmail.com', label: 'gmail.com', tag: 'Global Tech' },
  { domain: 'legacy-bank-test.local', label: 'legacy-bank-test.local', tag: 'Vulnerable' }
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
    <header className="aegis-header border-b border-[#1e293b] bg-[#090d16] sticky top-0 z-40 px-6 py-4 transition-colors shadow-sm">
      {/* 1. Top Identity & Status Bar */}
      <div className="soc-top-bar flex items-center justify-between flex-wrap gap-4 pb-3.5 mb-3.5 border-b border-[#1e293b]">
        {/* Left: Brand Identity & Logo */}
        <div className="soc-brand-group flex items-center gap-3">
          <div className="logo-badge-frame h-10 w-10 shrink-0 rounded-lg bg-[#0f172a] border border-[#23324d] flex items-center justify-center p-1 shadow-xs">
            <img
              src="/logo.png"
              alt="AegisCrypta Shield"
              className="h-8 w-8 object-contain shrink-0"
            />
          </div>
          <div>
            <div className="soc-platform-title flex items-center gap-2.5">
              <h1 className="brand-title font-black text-lg tracking-[0.06em] text-slate-100 uppercase leading-none">
                AEGISCRYPTA
              </h1>
              <span className="version-tag font-mono text-[10px] font-semibold tracking-wider px-2 py-0.5 rounded border border-emerald-500/30 bg-emerald-500/10 text-emerald-400">
                v2.4 SEC-OPS
              </span>
            </div>
            <p className="soc-platform-subtitle text-xs text-slate-400 font-normal tracking-tight mt-1">
              AI-Assisted Cryptographic Posture &amp; Mail Forensics Platform
            </p>
          </div>
        </div>

        {/* Right: Operational Status & Controls */}
        <div className="soc-telemetry-controls flex items-center gap-2.5 flex-wrap">
          {/* Telemetry Status Indicator */}
          <button
            type="button"
            onClick={onCheckHealth}
            disabled={checkingHealth}
            className={`status-pill-badge flex items-center gap-2 px-2.5 py-1.5 rounded-md border font-mono text-xs transition-all cursor-pointer ${
              backendOnline
                ? 'bg-emerald-950/40 border-emerald-500/30 text-emerald-300 hover:bg-emerald-900/40'
                : 'bg-amber-950/40 border-amber-500/30 text-amber-300 hover:bg-amber-900/40'
            }`}
            title="Click to probe backend /health status"
          >
            <span
              className={`h-2 w-2 rounded-full shrink-0 ${
                backendOnline ? 'bg-emerald-400 animate-pulse' : 'bg-amber-400'
              }`}
            />
            <span className="indicator-text font-medium">
              {checkingHealth
                ? 'Probing...'
                : backendOnline
                ? 'Live: Connected (Port 8000)'
                : 'Simulation Mode'}
            </span>
            <RefreshCw
              size={11}
              className={`text-slate-400 shrink-0 ${checkingHealth ? 'spinning' : ''}`}
            />
          </button>

          {/* Cryptographic Standard Tag */}
          <div className="pqc-mode-pill flex items-center gap-1.5 text-cyan-400 border border-cyan-500/30 bg-cyan-950/30 text-[11px] font-mono px-2.5 py-1.5 rounded-md">
            <Cpu size={12} className="text-cyan-400 shrink-0" />
            <span>PQC: ML-KEM-768 Hybrid</span>
          </div>

          {/* Quick Action Buttons */}
          <div className="quick-actions-group flex items-center gap-1.5 border-l border-[#1e293b] pl-2.5">
            <a
              href="http://localhost:8000/docs"
              target="_blank"
              rel="noreferrer"
              className="docs-api-btn flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-[#0f172a] hover:bg-[#161f32] border border-[#23324d] hover:border-[#334155] text-slate-300 hover:text-white transition-all text-xs font-mono"
              title="Open FastAPI Swagger Interactive API Documentation"
            >
              <FileText size={12} className="text-indigo-400 shrink-0" />
              <span className="hidden sm:inline">API Docs</span>
              <ExternalLink size={10} className="text-slate-400 shrink-0" />
            </a>

            <button
              type="button"
              onClick={onOpenSettings}
              className="settings-header-btn p-1.5 rounded-md bg-[#0f172a] hover:bg-[#161f32] border border-[#23324d] hover:border-[#334155] text-slate-300 hover:text-white transition-all flex items-center justify-center cursor-pointer"
              title="Console Settings &amp; Appearance"
              aria-label="Open Console Settings"
            >
              <Settings size={15} />
            </button>
          </div>
        </div>
      </div>

      {/* 2. Command Deck: Dual Mode & Domain Probe */}
      <div className="command-deck-container flex flex-col gap-2.5">
        <div className="flex items-center justify-between flex-wrap gap-3">
          {/* Segmented Mode Selector */}
          <div
            className="mode-toggle-group flex items-center p-1 bg-[#0f172a] border border-[#1e293b] rounded-lg gap-1"
            role="tablist"
          >
            <button
              role="tab"
              aria-selected={activeMode === 'domain'}
              onClick={() => setActiveMode('domain')}
              className={`mode-tab-button flex items-center gap-2 px-3.5 py-1.5 text-xs font-semibold rounded-md transition-all cursor-pointer ${
                activeMode === 'domain'
                  ? 'bg-[#1e293b] text-white shadow-xs border border-slate-700/60'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
              }`}
            >
              <Search size={13} className={activeMode === 'domain' ? 'text-indigo-400' : 'text-slate-400'} />
              <span>Live Active Domain Probe</span>
            </button>

            <button
              role="tab"
              aria-selected={activeMode === 'pcap'}
              onClick={() => setActiveMode('pcap')}
              className={`mode-tab-button flex items-center gap-2 px-3.5 py-1.5 text-xs font-semibold rounded-md transition-all cursor-pointer ${
                activeMode === 'pcap'
                  ? 'bg-[#1e293b] text-white shadow-xs border border-slate-700/60'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-slate-800/40'
              }`}
            >
              <UploadCloud size={13} className={activeMode === 'pcap' ? 'text-cyan-400' : 'text-slate-400'} />
              <span>Passive PCAP Forensic Upload</span>
            </button>
          </div>
        </div>

        {activeMode === 'domain' ? (
          <div className="domain-input-command-wrapper flex flex-col gap-2.5">
            {/* Search Input Bar */}
            <form
              onSubmit={handleSubmit}
              className="domain-input-form flex items-center bg-[#080c14] border border-[#23324d] focus-within:border-indigo-500 rounded-lg px-3 py-1.5 transition-all shadow-inner"
            >
              <div className="input-search-prefix pr-2.5 text-slate-400 flex items-center shrink-0">
                <Search size={15} />
              </div>
              <input
                type="text"
                value={localInput}
                onChange={(e) => setLocalInput(e.target.value)}
                placeholder="Enter domain for cryptographic probe (e.g. defense.nic.in, gov.in, rbi.org.in)..."
                className="domain-command-input flex-1 bg-transparent border-none outline-none text-slate-100 font-mono text-sm py-1 placeholder:text-slate-500"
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
                    : 'bg-indigo-600 hover:bg-indigo-500 text-white border border-indigo-500 shadow-xs'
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
                    <Zap size={13} className="text-amber-300" />
                    <span>Run Cryptographic Audit</span>
                  </>
                )}
              </button>
            </form>

            {/* Preset Target Pills */}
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
                          ? 'bg-[#161f32] border-indigo-500/80 text-indigo-300'
                          : 'bg-[#0f172a] border-[#23324d] text-slate-300 hover:border-slate-600 hover:bg-[#161f32] hover:text-white'
                      }`}
                      disabled={isLoading}
                    >
                      <span className="font-semibold">{item.label}</span>
                      <span
                        className={`preset-tag text-[10px] px-1.5 py-0.5 rounded font-mono ${
                          isActive
                            ? 'bg-indigo-950/80 text-indigo-300 border border-indigo-500/30'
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
          <div className="pcap-mode-summary-bar p-3 rounded-lg bg-[#080c14] border border-[#23324d] flex items-center gap-2.5 text-xs text-slate-300 font-mono">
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
