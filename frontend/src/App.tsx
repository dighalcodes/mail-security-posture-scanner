import React, { useState, useEffect, useCallback } from 'react';
import {
  Download,
  FileJson,
  Printer,
  Shield,
  Clock,
  Sparkles,
  RefreshCw,
  ExternalLink
} from 'lucide-react';
import {
  ScanResponse,
  ScanState,
  FindingSeverity,
  PcapAnalysisResponse,
  AppSettings
} from './types';
import {
  scanDomain,
  scanPcap,
  checkBackendHealth,
  fetchPdfReport
} from './api';
import { mockPcapAnalysis } from './mockData';

// Component imports
import { Header } from './components/Header';
import { HeroGauges } from './components/HeroGauges';
import { ProtocolMatrix } from './components/ProtocolMatrix';
import { HandshakeTable } from './components/HandshakeTable';
import { CertificateInspector } from './components/CertificateInspector';
import { RemediationEngine } from './components/RemediationEngine';
import { PcapForensicsView } from './components/PcapForensicsView';
import { TerminalDrawer } from './components/TerminalDrawer';
import { Toast } from './components/Toast';
import { Footer } from './components/Footer';
import { SettingsModal } from './components/SettingsModal';

interface LogEntry {
  id: string;
  timestamp: string;
  phase?: string;
  text: string;
  level?: 'info' | 'warn' | 'success' | 'error';
}

export function App() {
  const [domain, setDomain] = useState<string>('defense.gov.in');
  const [activeMode, setActiveMode] = useState<'domain' | 'pcap'>('domain');
  const [scanState, setScanState] = useState<ScanState>('IDLE');
  const [scanData, setScanData] = useState<ScanResponse | null>(null);
  const [pcapData, setPcapData] = useState<PcapAnalysisResponse | null>(mockPcapAnalysis);
  const [selectedSeverity, setSelectedSeverity] = useState<FindingSeverity | 'ALL'>('ALL');

  // Global Console Settings State with localStorage persistence
  const [settings, setSettings] = useState<AppSettings>(() => {
    const saved = localStorage.getItem('aegis_console_settings');
    if (saved) {
      try {
        return JSON.parse(saved);
      } catch {
        // fallback
      }
    }
    return {
      theme: 'dark',
      density: 'normal',
      aiDetail: 'verbose',
      apiBaseUrl: 'http://localhost:8000'
    };
  });
  const [isSettingsOpen, setIsSettingsOpen] = useState(false);
  const [isPinging, setIsPinging] = useState(false);
  
  // Backend connection state
  const [backendOnline, setBackendOnline] = useState<boolean | null>(null);
  const [checkingHealth, setCheckingHealth] = useState(false);
  const [isSimulatedMode, setIsSimulatedMode] = useState(false);
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  
  // Terminal Logs State
  const [logs, setLogs] = useState<LogEntry[]>([
    {
      id: 'init-1',
      timestamp: new Date().toLocaleTimeString(),
      phase: 'SYS',
      text: 'AegisCrypta ESPM Forensics Platform initialized in live operational mode.',
      level: 'info'
    },
    {
      id: 'init-2',
      timestamp: new Date().toLocaleTimeString(),
      phase: 'SYS',
      text: 'Resilient Multi-Port (25/587/465/443) Engine & FIPS 203 PQC evaluator ready.',
      level: 'success'
    }
  ]);
  const [currentPhaseText, setCurrentPhaseText] = useState<string>('');
  const [isExportingPdf, setIsExportingPdf] = useState(false);

  // Probe backend health on mount
  const handleCheckHealth = useCallback(async () => {
    setCheckingHealth(true);
    const isOnline = await checkBackendHealth();
    setBackendOnline(isOnline);
    setCheckingHealth(false);

    if (isOnline) {
      setIsSimulatedMode(false);
      setToastMessage(null);
      addLog('API', 'Backend connected at http://localhost:8000', 'success');
    } else {
      setIsSimulatedMode(false);
      setToastMessage('Backend Unreachable: AegisCrypta API is offline. Ensure uvicorn is running on port 8000.');
      addLog('API', 'Backend unreachable on port 8000.', 'warn');
    }
  }, []);

  useEffect(() => {
    handleCheckHealth();
  }, [handleCheckHealth]);

  // Console settings update handler with persistence
  const handleUpdateSettings = (newSettings: Partial<AppSettings>) => {
    setSettings((prev) => {
      const updated = { ...prev, ...newSettings };
      try {
        localStorage.setItem('aegis_console_settings', JSON.stringify(updated));
      } catch (err) {
        console.warn('Failed to persist settings', err);
      }
      return updated;
    });
  };

  // Sync theme and density attributes to DOM root
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', settings.theme);
    document.documentElement.setAttribute('data-density', settings.density);
  }, [settings.theme, settings.density]);

  // Handle live API ping probe from Settings Modal
  const handleTestPing = async () => {
    setIsPinging(true);
    addLog('API', `Initiating probe to configured endpoint: ${settings.apiBaseUrl}/health...`, 'info');
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 4000);
      const res = await fetch(`${settings.apiBaseUrl}/health`, {
        method: 'GET',
        signal: controller.signal
      });
      clearTimeout(timeoutId);

      if (res.ok) {
        setBackendOnline(true);
        setIsSimulatedMode(false);
        setToastMessage(null);
        addLog('API', `Endpoint ${settings.apiBaseUrl} responded 200 OK. Live connection established.`, 'success');
      } else {
        setBackendOnline(false);
        addLog('API', `Endpoint probe returned status ${res.status}. Standby mode.`, 'warn');
      }
    } catch (err: any) {
      setBackendOnline(false);
      addLog('API', `Endpoint probe error (${err?.message || 'timeout/refused'}).`, 'error');
    } finally {
      setIsPinging(false);
    }
  };

  const addLog = (
    phase: string,
    text: string,
    level: 'info' | 'warn' | 'success' | 'error' = 'info'
  ) => {
    const newEntry: LogEntry = {
      id: `${Date.now()}-${Math.random().toString(36).substr(2, 9)}`,
      timestamp: new Date().toLocaleTimeString(),
      phase,
      text,
      level
    };
    setLogs((prev) => [...prev, newEntry]);
  };

  // Ref to track latest scan invocation and prevent race conditions
  const scanCounterRef = React.useRef(0);

  // Run Domain Scan with Concurrent API Execution & Synchronized 5-Phase Telemetry
  const handleRunDomainScan = async (targetDomain?: string) => {
    const target = (targetDomain || domain).trim();
    if (!target) return;

    const currentScanId = ++scanCounterRef.current;
    setScanState('SCANNING');
    setCurrentPhaseText('Phase 1: Upstream Public DNS Discovery...');

    // Initiate backend API call concurrently with synchronized telemetry log animation
    const scanPromise = scanDomain(target);

    const phases = [
      { phase: '[1/5]', text: 'Phase 1: Upstream Public DNS Discovery (MX, SPF, DMARC, MTA-STS)...' },
      { phase: '[2/5]', text: 'Phase 2: Multi-Port SMTP & TLS Probe (Ports 25/587/465/443)...' },
      { phase: '[3/5]', text: 'Phase 3: X.509 Certificate Chain & SHA-256 Fingerprint Extraction...' },
      { phase: '[4/5]', text: 'Phase 4: Cipher Suite & PQC Readiness Audit (ML-KEM / Kyber)...' },
      { phase: '[5/5]', text: 'Phase 5: Deterministic Posture Scoring & AI Remediation Synthesis...' }
    ];

    // Stream logs progressively
    for (let i = 0; i < phases.length; i++) {
      if (currentScanId !== scanCounterRef.current) return;
      setCurrentPhaseText(phases[i].phase);
      addLog(phases[i].phase, phases[i].text, 'info');
      await new Promise((r) => setTimeout(r, 160));
    }

    try {
      const result = await scanPromise;
      if (currentScanId !== scanCounterRef.current) return;

      setScanData(result.data);
      setScanState('SUCCESS');
      setIsSimulatedMode(false);
      setBackendOnline(true);
      setToastMessage(null);
      addLog('RESULT', `Live scan completed for ${target}. Deterministic Score: ${result.data.score}/100 [Grade: ${result.data.crypto_posture?.grade || 'N/A'}]`, 'success');
    } catch (err: any) {
      if (currentScanId !== scanCounterRef.current) return;
      setScanState('ERROR');
      const isUnreachable = !err.response || err.code === 'ERR_NETWORK' || err.message?.includes('Network Error');
      const errorMsg = err.response?.data?.detail || err.response?.data?.message || err.message || 'API connection failed';

      if (isUnreachable) {
        setBackendOnline(false);
        setToastMessage('Backend Unreachable: AegisCrypta API is offline. Ensure uvicorn is running on port 8000.');
        addLog('API', `Backend server unreachable at http://localhost:8000 (${errorMsg}).`, 'error');
      } else {
        setToastMessage(`Scan Failed: ${errorMsg}`);
        addLog('ERROR', `Active scan failed for ${target}: ${errorMsg}`, 'error');
      }
    } finally {
      if (currentScanId === scanCounterRef.current) {
        setCurrentPhaseText('');
      }
    }
  };


  // Run PCAP Analysis
  const handleUploadPcap = async (file: File) => {
    setScanState('SCANNING');
    addLog('PCAP', `Commencing stream reassembly for capture file: ${file.name}...`, 'info');

    try {
      const res = await scanPcap(file);
      setPcapData(res.data);
      setScanState('SUCCESS');

      if (res.isFallback) {
        setIsSimulatedMode(true);
        setToastMessage('Simulation Mode: Displaying Forensic Telemetry');
        addLog('PCAP', `Forensic replay generated ${res.data.streams.length} reconstructed TCP streams (Simulation).`, 'warn');
      } else {
        addLog('PCAP', `Backend reassembled ${res.data.streams.length} TCP streams from live packet bytes.`, 'success');
      }
    } catch (err: any) {
      setScanState('ERROR');
      addLog('PCAP', `PCAP analysis error: ${err.message}`, 'error');
    }
  };

  // Report Export Handlers
  const handleExportJson = () => {
    const payload = activeMode === 'domain' ? scanData : pcapData;
    const jsonStr = JSON.stringify(payload, null, 2);
    const blob = new Blob([jsonStr], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'aegiscrypta-audit.json';
    a.click();
    URL.revokeObjectURL(url);
    addLog('EXPORT', 'Raw JSON telemetry exported to local filesystem.', 'success');
  };

  const handleExportPdf = async () => {
    setIsExportingPdf(true);
    addLog('EXPORT', `Generating forensic PDF report for ${domain}...`, 'info');

    try {
      const pdfBlob = await fetchPdfReport(domain);
      if (pdfBlob && pdfBlob.size > 0) {
        const url = URL.createObjectURL(pdfBlob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `aegiscrypta_forensic_report_${domain.replace(/\./g, '_')}.pdf`;
        a.click();
        URL.revokeObjectURL(url);
        addLog('EXPORT', 'Official PDF report downloaded via FastAPI backend.', 'success');
      } else {
        // Fallback to client print
        addLog('EXPORT', 'Backend PDF generator unavailable. Launching client-side styled print dossier.', 'warn');
        window.print();
      }
    } catch {
      window.print();
    } finally {
      setIsExportingPdf(false);
    }
  };

  return (
    <div className="aegis-app-shell" data-theme={settings.theme} data-density={settings.density}>
      {/* Top Command Bar */}
      <Header
        domain={domain}
        setDomain={setDomain}
        onScan={handleRunDomainScan}
        scanState={scanState}
        currentPhaseText={currentPhaseText}
        activeMode={activeMode}
        setActiveMode={setActiveMode}
        backendOnline={backendOnline}
        checkingHealth={checkingHealth}
        onCheckHealth={handleCheckHealth}
        isSimulatedMode={isSimulatedMode}
        onOpenSettings={() => setIsSettingsOpen(true)}
      />

      {/* Main Dashboard Canvas */}
      <main className="dashboard-main-canvas">
        {/* Export & Action Utility Toolbar */}
        <div className="report-action-toolbar">
          <div className="toolbar-info">
            <span className="text-slate-400">Target:</span>
            <span className="text-cyan-300 font-semibold">{scanData ? scanData.domain : 'Awaiting Input'}</span>
            <span className="text-slate-600">|</span>
            <span className="text-slate-400">Score:</span>
            <span className={scanData ? "text-emerald-400 font-bold" : "text-slate-500 font-bold"}>
              {scanData ? `${scanData.score}/100` : '--/100'}
            </span>
            <span className="text-slate-600">|</span>
            <span className="text-slate-500 font-mono text-[11px]">
              {scanData ? `Last Audit: ${new Date(scanData.scanned_at).toLocaleString()}` : 'Status: Standby'}
            </span>
          </div>

          <div className="toolbar-buttons-group">
            <button
              onClick={handleExportPdf}
              disabled={!scanData || isExportingPdf}
              className="export-action-btn primary"
              title="Download or Print Defense Dossier PDF Report"
            >
              {isExportingPdf ? (
                <RefreshCw size={14} className="spinning" />
              ) : (
                <Download size={14} />
              )}
              <span>{isExportingPdf ? 'Generating PDF...' : 'Export Forensic PDF'}</span>
            </button>

            <button
              onClick={handleExportJson}
              disabled={!scanData}
              className="export-action-btn"
              title="Download Raw JSON Scan Payload"
            >
              <FileJson size={14} className="text-cyan-400" />
              <span>Export Raw JSON</span>
            </button>
          </div>
        </div>

        {activeMode === 'domain' ? (
          scanData ? (
            <>
              {/* 1. Hero Summary Gauges */}
              <HeroGauges
                data={scanData}
                selectedSeverity={selectedSeverity}
                onSelectSeverity={(sev) => setSelectedSeverity(sev)}
              />

              {/* 2. Protocol & DNS Authority Matrix */}
              <ProtocolMatrix data={scanData} />

              {/* 3. SMTP Handshake & Cipher Suite Inspector */}
              <HandshakeTable data={scanData} />

              {/* 4. X.509 Certificate Chain Inspector */}
              <CertificateInspector data={scanData} />

              {/* 5. Interactive AI Remediation & Configuration Engine */}
              <RemediationEngine
                data={scanData}
                selectedSeverity={selectedSeverity}
                setSelectedSeverity={setSelectedSeverity}
                aiDetail={settings.aiDetail}
              />
            </>
          ) : (
            <div className="awaiting-domain-hero border border-[#1e293b] rounded-2xl bg-[#090e1a]/80 backdrop-blur-md p-10 text-center my-6 shadow-2xl relative overflow-hidden">
              <div className="max-w-2xl mx-auto flex flex-col items-center">
                <div className="h-16 w-16 rounded-2xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400 mb-6 shadow-lg shadow-cyan-500/10">
                  <Shield size={36} />
                </div>
                <h2 className="text-2xl font-black text-slate-100 tracking-wide uppercase mb-3">
                  Awaiting Target Domain
                </h2>
                <p className="text-slate-400 text-sm leading-relaxed mb-8">
                  Select an institutional preset below or enter any domain in the command bar above to initiate a live multi-port cryptographic audit across upstream DNS, SMTP STARTTLS (25/587/465/443), and post-quantum key exchange posture.
                </p>

                {/* Quick Presets */}
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-3.5 w-full mb-10">
                  {[
                    { domain: 'defense.gov.in', desc: 'Apex Zone (NXDOMAIN safe)', tag: 'Gov / Apex' },
                    { domain: 'rbi.org.in', desc: 'Strict SPF / Reject DMARC', tag: 'BFSI Strict' },
                    { domain: 'gmail.com', desc: 'MTA-STS / TLS 1.3 / DMARC', tag: 'Global Tech' }
                  ].map((preset) => (
                    <button
                      key={preset.domain}
                      onClick={() => {
                        setDomain(preset.domain);
                        handleRunDomainScan(preset.domain);
                      }}
                      className="flex flex-col items-start p-4 rounded-xl border border-[#1e293b] bg-[#0c1322] hover:bg-[#131d33] hover:border-cyan-500/50 transition-all text-left group shadow-xs cursor-pointer"
                    >
                      <div className="flex items-center justify-between w-full mb-1.5">
                        <span className="font-mono text-xs font-bold text-cyan-300 group-hover:text-cyan-200">
                          {preset.domain}
                        </span>
                        <span className="text-[10px] px-1.5 py-0.5 rounded bg-cyan-950/80 border border-cyan-800/40 text-cyan-400 font-mono">
                          {preset.tag}
                        </span>
                      </div>
                      <span className="text-[11px] text-slate-400">
                        {preset.desc}
                      </span>
                    </button>
                  ))}
                </div>

                {/* 5-Phase Pipeline Preview */}
                <div className="w-full border-t border-[#1e293b] pt-8">
                  <div className="text-[11px] font-mono text-slate-400 uppercase tracking-widest mb-4">
                    Deterministic 5-Phase Inspection Pipeline
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-5 gap-2 text-left">
                    {[
                      { phase: '01', title: 'Public DNS', desc: 'MX, SPF, DMARC, MTA-STS' },
                      { phase: '02', title: 'Multi-Port Probe', desc: 'Ports 25 / 587 / 465 / 443' },
                      { phase: '03', title: 'X.509 Chain', desc: 'SANs & SHA-256 Fingerprint' },
                      { phase: '04', title: 'PQC Audit', desc: 'ML-KEM / Kyber & Ciphers' },
                      { phase: '05', title: 'Math Scoring', desc: 'Deterministic 0-100 Rubric' }
                    ].map((step) => (
                      <div key={step.phase} className="p-3 rounded-lg bg-[#0c121e] border border-[#1e293b]/70">
                        <div className="text-cyan-400 font-mono text-[10px] font-bold">{step.phase}</div>
                        <div className="text-slate-200 text-xs font-semibold mt-0.5">{step.title}</div>
                        <div className="text-slate-400 text-[10px] mt-1 leading-tight">{step.desc}</div>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          )
        ) : (
          /* Passive PCAP Forensic View */
          <PcapForensicsView
            pcapData={pcapData}
            onUploadPcap={handleUploadPcap}
            isLoading={scanState === 'SCANNING'}
          />
        )}
      </main>

      {/* Institutional Defense Footer */}
      <Footer />

      {/* Console Settings & Theme Configuration Modal */}
      <SettingsModal
        isOpen={isSettingsOpen}
        onClose={() => setIsSettingsOpen(false)}
        settings={settings}
        onUpdateSettings={handleUpdateSettings}
        backendOnline={backendOnline}
        onTestPing={handleTestPing}
        isPinging={isPinging}
      />

      {/* Terminal Drawer */}
      <TerminalDrawer
        logs={logs}
        isLoading={scanState === 'SCANNING'}
        onClearLogs={() => setLogs([])}
      />

      {/* Amber Notification Toast for Offline/Simulation mode */}
      {toastMessage && (
        <Toast
          message={toastMessage}
          type="amber"
          onDismiss={() => setToastMessage(null)}
          onRetry={handleCheckHealth}
          isRetrying={checkingHealth}
        />
      )}
    </div>
  );
}

export default App;
