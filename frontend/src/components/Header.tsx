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
  { domain: 'defense.gov.in', label: 'defense.gov.in', tag: 'Apex Zone' },
  { domain: 'rbi.org.in', label: 'rbi.org.in', tag: 'BFSI Strict' },
  { domain: 'gmail.com', label: 'gmail.com', tag: 'Global Tech' }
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
    <header className="aegis-header sticky top-0 z-40 px-6 py-4 transition-colors">
      {/* 1. Top Identity & Status Bar */}
      <div className="soc-top-bar flex items-center justify-between flex-wrap gap-4 pb-3.5 mb-3.5 border-b">
        {/* Left: Pure Floating Logo & Brand Identity */}
        <div className="soc-brand-group flex items-center gap-3.5">
          <img
            src="/logo.png"
            alt="AegisCrypta Shield"
            className="h-10 w-10 shrink-0 object-contain drop-shadow-[0_0_12px_rgba(16,185,129,0.35)] transition-transform duration-300 hover:scale-105 cursor-pointer"
            onClick={() => window.scrollTo({ top: 0, behavior: 'smooth' })}
          />
          <div>
            <div className="soc-platform-title flex items-center gap-2.5">
              <h1 className="brand-wordmark font-extrabold text-xl tracking-wider uppercase leading-none">
                AEGISCRYPTA
              </h1>
              <span className="version-pill font-mono text-[10px] font-semibold tracking-wider px-2 py-0.5 rounded-full border">
                v2.4 SEC-OPS
              </span>
            </div>
            <p className="brand-subtitle text-xs font-medium tracking-tight mt-1">
              AI-Assisted Cryptographic Posture &amp; Mail Forensics Engine
            </p>
          </div>
        </div>

        {/* Right: Operational Status, PQC & Controls */}
        <div className="soc-telemetry-controls flex items-center gap-2.5 flex-wrap">
          {/* Active Backend Status Pill with Pulsing Live Indicator */}
          <button
            type="button"
            onClick={onCheckHealth}
            disabled={checkingHealth}
            className={`status-pill-badge flex items-center gap-2 px-2.5 py-1.5 rounded-md border font-mono text-xs transition-all cursor-pointer ${
              backendOnline
                ? 'connected'
                : 'disconnected'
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
              className={`shrink-0 opacity-70 ${checkingHealth ? 'spinning' : ''}`}
            />
          </button>

          {/* PQC Ready Indicator Pill */}
          <div className="pqc-mode-pill flex items-center gap-1.5 text-[11px] font-mono px-2.5 py-1.5 rounded-md border">
            <Cpu size={12} className="shrink-0" />
            <span>PQC: ML-KEM-768 Hybrid</span>
          </div>

          {/* Quick Action Buttons */}
          <div className="quick-actions-group flex items-center gap-1.5 border-l pl-2.5">
            <a
              href="http://localhost:8000/docs"
              target="_blank"
              rel="noreferrer"
              className="docs-api-btn flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border text-xs font-mono transition-all"
              title="Open FastAPI Swagger Interactive API Documentation"
            >
              <FileText size={12} className="text-indigo-400 shrink-0" />
              <span className="hidden sm:inline">API Docs</span>
              <ExternalLink size={10} className="shrink-0 opacity-60" />
            </a>

            <button
              type="button"
              onClick={onOpenSettings}
              className="settings-header-btn p-1.5 rounded-md border transition-all flex items-center justify-center cursor-pointer"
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
            className="mode-toggle-group flex items-center p-1 rounded-lg gap-1 border"
            role="tablist"
          >
            <button
              role="tab"
              aria-selected={activeMode === 'domain'}
              onClick={() => setActiveMode('domain')}
              className={`mode-tab-button flex items-center gap-2 px-3.5 py-1.5 text-xs font-semibold rounded-md transition-all cursor-pointer ${
                activeMode === 'domain' ? 'active' : ''
              }`}
            >
              <Search size={13} className={activeMode === 'domain' ? 'text-indigo-500' : 'opacity-60'} />
              <span>Live Active Domain Probe</span>
            </button>

            <button
              role="tab"
              aria-selected={activeMode === 'pcap'}
              onClick={() => setActiveMode('pcap')}
              className={`mode-tab-button flex items-center gap-2 px-3.5 py-1.5 text-xs font-semibold rounded-md transition-all cursor-pointer ${
                activeMode === 'pcap' ? 'active' : ''
              }`}
            >
              <UploadCloud size={13} className={activeMode === 'pcap' ? 'text-cyan-500' : 'opacity-60'} />
              <span>Passive PCAP Forensic Upload</span>
            </button>
          </div>
        </div>

        {activeMode === 'domain' ? (
          <div className="domain-input-command-wrapper flex flex-col gap-2.5">
            {/* Search Input Bar */}
            <form
              onSubmit={handleSubmit}
              className="domain-input-form flex items-center rounded-lg px-3 py-1.5 transition-all border shadow-xs"
            >
              <div className="input-search-prefix pr-2.5 flex items-center shrink-0 opacity-60">
                <Search size={15} />
              </div>
              <input
                type="text"
                value={localInput}
                onChange={(e) => setLocalInput(e.target.value)}
                placeholder="Enter domain for cryptographic probe (e.g. defense.gov.in, rbi.org.in, gmail.com)..."
                className="domain-command-input flex-1 bg-transparent border-none outline-none font-mono text-sm py-1"
                disabled={isLoading}
                spellCheck={false}
              />
              {localInput && !isLoading && (
                <button
                  type="button"
                  onClick={() => setLocalInput('')}
                  className="clear-input-btn px-2 text-base transition-colors cursor-pointer opacity-60 hover:opacity-100"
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
              <span className="presets-label font-mono text-[11px] font-medium uppercase tracking-wider shrink-0">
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
                        isActive ? 'active' : ''
                      }`}
                      disabled={isLoading}
                    >
                      <span className="font-semibold">{item.label}</span>
                      <span className="preset-tag text-[10px] px-1.5 py-0.5 rounded font-mono">
                        {item.tag}
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>
          </div>
        ) : (
          <div className="pcap-mode-summary-bar p-3 rounded-lg border flex items-center gap-2.5 text-xs font-mono">
            <UploadCloud size={16} className="text-cyan-500 shrink-0" />
            <span>
              Passive PCAP Ingestion Mode: Upload <strong>.pcap</strong> or <strong>.pcapng</strong> network captures for offline stream reassembly, STARTTLS downgrade detection, and passive certificate forensics.
            </span>
          </div>
        )}
      </div>
    </header>
  );
};
