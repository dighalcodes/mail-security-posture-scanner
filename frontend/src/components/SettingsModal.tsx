import React, { useState } from 'react';
import {
  X,
  Moon,
  Sun,
  Shield,
  Sliders,
  Sparkles,
  Server,
  RefreshCw,
  CheckCircle2,
  AlertCircle,
  Eye,
  FileText,
  Check
} from 'lucide-react';
import { AppSettings } from '../types';

interface SettingsModalProps {
  isOpen: boolean;
  onClose: () => void;
  settings: AppSettings;
  onUpdateSettings: (newSettings: Partial<AppSettings>) => void;
  backendOnline: boolean | null;
  onTestPing: () => Promise<void>;
  isPinging: boolean;
}

export const SettingsModal: React.FC<SettingsModalProps> = ({
  isOpen,
  onClose,
  settings,
  onUpdateSettings,
  backendOnline,
  onTestPing,
  isPinging
}) => {
  const [localApiUrl, setLocalApiUrl] = useState(settings.apiBaseUrl);
  const [urlSaved, setUrlSaved] = useState(false);

  if (!isOpen) return null;

  const handleSaveApiUrl = (e: React.FormEvent) => {
    e.preventDefault();
    onUpdateSettings({ apiBaseUrl: localApiUrl });
    setUrlSaved(true);
    setTimeout(() => setUrlSaved(false), 2000);
  };

  return (
    <div className="settings-modal-backdrop" onClick={onClose} role="presentation">
      <div
        className="settings-modal-dialog"
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-modal="true"
        aria-labelledby="settings-modal-title"
      >
        {/* Modal Header */}
        <div className="settings-modal-header">
          <div className="flex items-center gap-2.5">
            <div className="settings-icon-bubble">
              <Sliders size={16} />
            </div>
            <div>
              <h3 id="settings-modal-title" className="settings-modal-title">
                Console Settings &amp; Preferences
              </h3>
              <p className="settings-modal-subtitle">
                Configure visual density, appearance mode, and telemetry engine parameters.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="settings-close-btn"
            title="Close Settings"
            aria-label="Close"
          >
            <X size={16} />
          </button>
        </div>

        {/* Modal Body */}
        <div className="settings-modal-body">
          {/* 1. Theme Selection */}
          <section className="settings-section">
            <div className="section-label-group">
              <span className="settings-section-title">Visual Theme &amp; Contrast</span>
              <span className="settings-section-desc">
                Select your operational display mode for SOC control room environments.
              </span>
            </div>

            <div className="theme-options-grid">
              {/* Dark Theme */}
              <button
                type="button"
                onClick={() => onUpdateSettings({ theme: 'dark' })}
                className={`theme-card ${settings.theme === 'dark' ? 'active' : ''}`}
              >
                <div className="theme-swatch dark-swatch">
                  <div className="swatch-header" />
                  <div className="swatch-body">
                    <div className="swatch-line line-primary" />
                    <div className="swatch-line line-muted" />
                  </div>
                </div>
                <div className="theme-meta">
                  <div className="theme-meta-title">
                    <Moon size={13} className="text-indigo-400" />
                    <span className="theme-name">Deep Dark</span>
                    {settings.theme === 'dark' && <Check size={12} className="text-emerald-400 ml-auto" />}
                  </div>
                  <span className="theme-hint">#090d16 Slate SOC Base</span>
                </div>
              </button>

              {/* Light Theme */}
              <button
                type="button"
                onClick={() => onUpdateSettings({ theme: 'light' })}
                className={`theme-card ${settings.theme === 'light' ? 'active' : ''}`}
              >
                <div className="theme-swatch light-swatch">
                  <div className="swatch-header" />
                  <div className="swatch-body">
                    <div className="swatch-line line-primary" />
                    <div className="swatch-line line-muted" />
                  </div>
                </div>
                <div className="theme-meta">
                  <div className="theme-meta-title">
                    <Sun size={13} className="text-amber-500" />
                    <span className="theme-name">Slate Light</span>
                    {settings.theme === 'light' && <Check size={12} className="text-indigo-600 ml-auto" />}
                  </div>
                  <span className="theme-hint">#f8fafc Daylight Mode</span>
                </div>
              </button>

              {/* High-Contrast SOC Theme */}
              <button
                type="button"
                onClick={() => onUpdateSettings({ theme: 'high-contrast' })}
                className={`theme-card ${settings.theme === 'high-contrast' ? 'active' : ''}`}
              >
                <div className="theme-swatch high-contrast-swatch">
                  <div className="swatch-header" />
                  <div className="swatch-body">
                    <div className="swatch-line line-primary" />
                    <div className="swatch-line line-muted" />
                  </div>
                </div>
                <div className="theme-meta">
                  <div className="theme-meta-title">
                    <Shield size={13} className="text-cyan-400" />
                    <span className="theme-name">High-Contrast</span>
                    {settings.theme === 'high-contrast' && <Check size={12} className="text-cyan-400 ml-auto" />}
                  </div>
                  <span className="theme-hint">Pure Black &amp; Neon Accents</span>
                </div>
              </button>
            </div>
          </section>

          {/* 2. Telemetry Density */}
          <section className="settings-section">
            <div className="section-label-group">
              <span className="settings-section-title">Telemetry Display Density</span>
              <span className="settings-section-desc">
                Adjust table row height and padding to fit your monitor layout.
              </span>
            </div>

            <div className="toggle-segmented-control" role="radiogroup">
              <button
                type="button"
                role="radio"
                aria-checked={settings.density === 'normal'}
                onClick={() => onUpdateSettings({ density: 'normal' })}
                className={`segmented-pill-btn ${settings.density === 'normal' ? 'active' : ''}`}
              >
                <Eye size={13} />
                <span>Normal Density (Spacious)</span>
              </button>
              <button
                type="button"
                role="radio"
                aria-checked={settings.density === 'compact'}
                onClick={() => onUpdateSettings({ density: 'compact' })}
                className={`segmented-pill-btn ${settings.density === 'compact' ? 'active' : ''}`}
              >
                <Sliders size={13} />
                <span>Compact SOC (High Information Density)</span>
              </button>
            </div>
          </section>

          {/* 3. AI Insights Detail Level */}
          <section className="settings-section">
            <div className="section-label-group">
              <span className="settings-section-title">AI Remediation Detail Level</span>
              <span className="settings-section-desc">
                Control the depth of AI findings and configuration explanations.
              </span>
            </div>

            <div className="toggle-segmented-control" role="radiogroup">
              <button
                type="button"
                role="radio"
                aria-checked={settings.aiDetail === 'verbose'}
                onClick={() => onUpdateSettings({ aiDetail: 'verbose' })}
                className={`segmented-pill-btn ${settings.aiDetail === 'verbose' ? 'active' : ''}`}
              >
                <Sparkles size={13} />
                <span>Verbose (Deep Cryptographic Blueprint)</span>
              </button>
              <button
                type="button"
                role="radio"
                aria-checked={settings.aiDetail === 'executive'}
                onClick={() => onUpdateSettings({ aiDetail: 'executive' })}
                className={`segmented-pill-btn ${settings.aiDetail === 'executive' ? 'active' : ''}`}
              >
                <FileText size={13} />
                <span>Executive Summary (Action-Only)</span>
              </button>
            </div>
          </section>

          {/* 4. API Endpoint Configuration */}
          <section className="settings-section">
            <div className="section-label-group">
              <span className="settings-section-title">FastAPI Backend Gateway</span>
              <span className="settings-section-desc">
                Configured REST endpoint for cryptographic scans and live probes.
              </span>
            </div>

            <form onSubmit={handleSaveApiUrl} className="api-endpoint-form">
              <div className="api-input-wrap">
                <div className="api-icon-prefix">
                  <Server size={14} />
                </div>
                <input
                  type="text"
                  value={localApiUrl}
                  onChange={(e) => setLocalApiUrl(e.target.value)}
                  placeholder="http://localhost:8000"
                  className="api-input"
                  spellCheck={false}
                />
                <button
                  type="submit"
                  className="save-endpoint-btn font-mono text-xs"
                >
                  {urlSaved ? 'Saved ✓' : 'Save'}
                </button>
              </div>

              <div className="api-status-row">
                <div className="flex items-center gap-2 font-mono text-xs">
                  <span className="status-label">Connection:</span>
                  <span
                    className={`status-indicator-tag ${
                      backendOnline ? 'online' : 'standby'
                    }`}
                  >
                    {backendOnline ? (
                      <>
                        <CheckCircle2 size={12} />
                        <span>Connected (Live API)</span>
                      </>
                    ) : (
                      <>
                        <AlertCircle size={12} />
                        <span>Standby (Simulation)</span>
                      </>
                    )}
                  </span>
                </div>

                <button
                  type="button"
                  onClick={onTestPing}
                  disabled={isPinging}
                  className="test-ping-btn"
                >
                  <RefreshCw size={11} className={isPinging ? 'spinning' : ''} />
                  <span>{isPinging ? 'Probing /health...' : 'Test Ping'}</span>
                </button>
              </div>
            </form>
          </section>
        </div>

        {/* Modal Footer */}
        <div className="settings-modal-footer">
          <span className="modal-footer-meta font-mono text-[11px]">
            AegisCrypta v2.4 SEC-OPS • Client State Synced
          </span>
          <button
            type="button"
            onClick={onClose}
            className="settings-done-btn"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );
};
