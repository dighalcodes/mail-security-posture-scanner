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
  FileText
} from 'lucide-react';
import { AppSettings, AppTheme, TelemetryDensity, AiDetailLevel } from '../types';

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
    <div className="settings-modal-backdrop" onClick={onClose}>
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
              <Sliders size={16} className="text-cyan-400" />
            </div>
            <div>
              <h3 id="settings-modal-title" className="settings-modal-title">
                Console Settings & Preferences
              </h3>
              <p className="settings-modal-subtitle">
                Configure visual density, appearance mode, and telemetry engine parameters.
              </p>
            </div>
          </div>
          <button
            onClick={onClose}
            className="settings-close-btn"
            title="Close Settings"
          >
            <X size={16} />
          </button>
        </div>

        {/* Modal Body */}
        <div className="settings-modal-body">
          {/* 1. Theme Selection */}
          <section className="settings-section">
            <div className="section-label-group">
              <span className="settings-section-title">Visual Theme & Contrast</span>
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
                <div className="theme-preview dark-preview">
                  <div className="preview-canvas" />
                  <div className="preview-accent emerald" />
                </div>
                <div className="theme-meta">
                  <div className="flex items-center gap-1.5">
                    <Moon size={13} className="text-indigo-400" />
                    <span className="theme-name">Deep Dark</span>
                  </div>
                  <span className="theme-desc">#090d16 Slate SOC Base</span>
                </div>
              </button>

              {/* Light Theme */}
              <button
                type="button"
                onClick={() => onUpdateSettings({ theme: 'light' })}
                className={`theme-card ${settings.theme === 'light' ? 'active' : ''}`}
              >
                <div className="theme-preview light-preview">
                  <div className="preview-canvas" />
                  <div className="preview-accent indigo" />
                </div>
                <div className="theme-meta">
                  <div className="flex items-center gap-1.5">
                    <Sun size={13} className="text-amber-500" />
                    <span className="theme-name">Slate Light</span>
                  </div>
                  <span className="theme-desc">#f8fafc Daylight Mode</span>
                </div>
              </button>

              {/* High-Contrast SOC Theme */}
              <button
                type="button"
                onClick={() => onUpdateSettings({ theme: 'high-contrast' })}
                className={`theme-card ${settings.theme === 'high-contrast' ? 'active' : ''}`}
              >
                <div className="theme-preview high-contrast-preview">
                  <div className="preview-canvas" />
                  <div className="preview-accent cyan" />
                </div>
                <div className="theme-meta">
                  <div className="flex items-center gap-1.5">
                    <Shield size={13} className="text-cyan-400" />
                    <span className="theme-name">High-Contrast</span>
                  </div>
                  <span className="theme-desc">Pure Black & Neon Accents</span>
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

            <div className="toggle-segmented-control">
              <button
                type="button"
                onClick={() => onUpdateSettings({ density: 'normal' })}
                className={`segment-btn ${settings.density === 'normal' ? 'active' : ''}`}
              >
                <Eye size={13} />
                <span>Normal Density (Spacious)</span>
              </button>
              <button
                type="button"
                onClick={() => onUpdateSettings({ density: 'compact' })}
                className={`segment-btn ${settings.density === 'compact' ? 'active' : ''}`}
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

            <div className="toggle-segmented-control">
              <button
                type="button"
                onClick={() => onUpdateSettings({ aiDetail: 'verbose' })}
                className={`segment-btn ${settings.aiDetail === 'verbose' ? 'active' : ''}`}
              >
                <Sparkles size={13} />
                <span>Verbose (Deep Cryptographic Blueprint)</span>
              </button>
              <button
                type="button"
                onClick={() => onUpdateSettings({ aiDetail: 'executive' })}
                className={`segment-btn ${settings.aiDetail === 'executive' ? 'active' : ''}`}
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

            <form onSubmit={handleSaveApiUrl} className="api-config-form">
              <div className="api-input-row">
                <Server size={14} className="text-slate-400 shrink-0" />
                <input
                  type="text"
                  value={localApiUrl}
                  onChange={(e) => setLocalApiUrl(e.target.value)}
                  placeholder="http://localhost:8000"
                  className="api-url-input font-mono text-xs"
                />
                <button
                  type="submit"
                  className="save-url-btn font-mono text-xs"
                >
                  {urlSaved ? 'Saved' : 'Save'}
                </button>
              </div>

              <div className="api-status-row">
                <div className="flex items-center gap-1.5 font-mono text-xs">
                  <span className="text-slate-400">Connection Status:</span>
                  <span
                    className={`status-pill ${
                      backendOnline ? 'text-emerald-400' : 'text-amber-400'
                    } flex items-center gap-1 font-semibold`}
                  >
                    {backendOnline ? (
                      <>
                        <CheckCircle2 size={12} />
                        Connected (Live API)
                      </>
                    ) : (
                      <>
                        <AlertCircle size={12} />
                        Standby (Offline Simulation)
                      </>
                    )}
                  </span>
                </div>

                <button
                  type="button"
                  onClick={onTestPing}
                  disabled={isPinging}
                  className="ping-test-btn font-mono text-xs flex items-center gap-1.5"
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
          <span className="font-mono text-[11px] text-slate-500">
            AegisCrypta Engine v2.4 • Client State Synced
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
