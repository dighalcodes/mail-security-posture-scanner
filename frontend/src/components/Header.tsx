import React, { useState } from 'react';
import {
  Shield,
  ShieldCheck,
  Search,
  UploadCloud,
  Terminal,
  Activity,
  RefreshCw,
  Server,
  Zap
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
}

export const PRESET_DOMAINS = [
  { domain: 'gov.in', label: 'gov.in', tag: 'Standard Govt' },
  { domain: 'defense.nic.in', label: 'defense.nic.in', tag: 'PQC Military' },
  { domain: 'gmail.com', label: 'gmail.com', tag: 'Enterprise' },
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
  isSimulatedMode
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
    <header className="aegis-header">
      {/* Top SOC Bar */}
      <div className="soc-status-strip">
        <div className="soc-brand-group">
          <div className="shield-emblem">
            <ShieldCheck className="shield-icon" size={20} />
            <span className="pulse-ring" />
          </div>
          <div>
            <div className="soc-platform-title">
              <h1 className="brand-name">AEGISCRYPTA</h1>
              <span className="sih-tag">SIH2026159</span>
            </div>
            <span className="soc-platform-subtitle">
              AI-Assisted Cryptographic Security Posture & Mail Forensics Platform
            </span>
          </div>
        </div>

        <div className="soc-telemetry-controls">
          {/* Backend Status Badge */}
          <button
            onClick={onCheckHealth}
            disabled={checkingHealth}
            className={`status-pill-badge ${
              backendOnline ? 'online' : isSimulatedMode ? 'simulation' : 'standby'
            }`}
            title="Click to probe backend /health status"
          >
            <span className="indicator-dot" />
            <Server size={13} className="indicator-icon" />
            <span className="indicator-text">
              {checkingHealth
                ? 'Probing Backend...'
                : backendOnline
                ? 'Backend: Connected (Live)'
                : 'Backend: Standby (Offline Sim)'}
            </span>
            <RefreshCw
              size={12}
              className={`refresh-spin ${checkingHealth ? 'spinning' : ''}`}
            />
          </button>

          <div className="threat-matrix-pill">
            <Activity size={13} className="matrix-icon text-cyan-400" />
            <span>Cryptographic Readiness: Active</span>
          </div>
        </div>
      </div>

      {/* Dual-Mode Selector & Input Deck */}
      <div className="command-deck-container">
        <div className="mode-toggle-group" role="tablist">
          <button
            role="tab"
            aria-selected={activeMode === 'domain'}
            onClick={() => setActiveMode('domain')}
            className={`mode-tab-button ${activeMode === 'domain' ? 'active' : ''}`}
          >
            <Search size={15} />
            <span className="tab-text">Live Active Domain Probe</span>
            <span className="tab-indicator" />
          </button>

          <button
            role="tab"
            aria-selected={activeMode === 'pcap'}
            onClick={() => setActiveMode('pcap')}
            className={`mode-tab-button ${activeMode === 'pcap' ? 'active' : ''}`}
          >
            <UploadCloud size={15} />
            <span className="tab-text">Passive PCAP Forensic Upload</span>
            <span className="tab-indicator" />
          </button>
        </div>

        {activeMode === 'domain' ? (
          <div className="domain-input-command-wrapper">
            <form onSubmit={handleSubmit} className="domain-input-form">
              <div className="input-search-prefix">
                <Search size={16} className="text-slate-400" />
              </div>
              <input
                type="text"
                value={localInput}
                onChange={(e) => setLocalInput(e.target.value)}
                placeholder="Enter domain (e.g. defense.nic.in, gov.in, gmail.com)..."
                className="domain-command-input font-mono"
                disabled={isLoading}
                spellCheck={false}
              />
              {localInput && !isLoading && (
                <button
                  type="button"
                  onClick={() => setLocalInput('')}
                  className="clear-input-btn"
                  title="Clear"
                >
                  &times;
                </button>
              )}
              <button
                type="submit"
                disabled={isLoading || !localInput.trim()}
                className={`run-audit-btn ${isLoading ? 'loading' : ''}`}
              >
                {isLoading ? (
                  <>
                    <RefreshCw size={15} className="spinning" />
                    <span className="truncate max-w-[220px]">
                      {currentPhaseText || 'Auditing Posture...'}
                    </span>
                  </>
                ) : (
                  <>
                    <Zap size={15} />
                    <span>Run Posture Audit</span>
                  </>
                )}
              </button>
            </form>

            {/* Quick Preset Pills */}
            <div className="presets-wrapper">
              <span className="presets-label">Preset Targets:</span>
              <div className="presets-list">
                {PRESET_DOMAINS.map((item) => (
                  <button
                    key={item.domain}
                    type="button"
                    onClick={() => handlePresetClick(item.domain)}
                    className={`preset-pill ${domain === item.domain ? 'active' : ''}`}
                    disabled={isLoading}
                  >
                    <span className="font-mono text-xs">{item.label}</span>
                    <span className="preset-tag">{item.tag}</span>
                  </button>
                ))}
              </div>
            </div>
          </div>
        ) : (
          <div className="pcap-mode-summary-bar">
            <div className="pcap-summary-text">
              <UploadCloud size={16} className="text-cyan-400" />
              <span>
                Upload <strong>.pcap</strong> or <strong>.pcapng</strong> network dumps for offline TCP stream reassembly, STARTTLS downgrade detection, and passive certificate extraction.
              </span>
            </div>
          </div>
        )}
      </div>
    </header>
  );
};
