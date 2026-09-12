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
import { mockScanResponse, mockPcapAnalysis, getMockScanData } from './mockData';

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
  const [domain, setDomain] = useState<string>('defense.nic.in');
  const [activeMode, setActiveMode] = useState<'domain' | 'pcap'>('domain');
  const [scanState, setScanState] = useState<ScanState>('IDLE');
  const [scanData, setScanData] = useState<ScanResponse>(() => getMockScanData('defense.nic.in'));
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
  const [isSimulatedMode, setIsSimulatedMode] = useState(true);
  const [toastMessage, setToastMessage] = useState<string | null>(null);
  
  // Terminal Logs State
  const [logs, setLogs] = useState<LogEntry[]>([
    {
      id: 'init-1',
      timestamp: new Date().toLocaleTimeString(),
      phase: 'SYS',
      text: 'AegisCrypta v3.0 Defense Platform initialized.',
      level: 'info'
    },
    {
      id: 'init-2',
      timestamp: new Date().toLocaleTimeString(),
      phase: 'SYS',
      text: 'Autonomous AI Risk Synthesizer & FIPS 203 PQC engine loaded.',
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
      setIsSimulatedMode(true);
      setToastMessage('Simulation Mode: Displaying Forensic Telemetry');
      addLog('API', 'Backend unreachable on port 8000. Simulation mode active.', 'warn');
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
      addLog('API', `Endpoint probe error (${err?.message || 'timeout/refused'}). Retaining simulation mode.`, 'error');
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

  // Run Domain Scan with Sequential Phase Simulation
  const handleRunDomainScan = async (targetDomain?: string) => {
    const target = (targetDomain || domain).trim();
    if (!target) return;

    setScanState('SCANNING');
    setCurrentPhaseText('Phase [1/5] DNS Discovery...');

    const phases = [
      { phase: 'Phase 1/5', text: `[Phase 1/5] DNS Discovery & MX Resolver: Resolving SPF, DKIM, DMARC, MTA-STS, DANE/TLSA for ${target}...` },
      { phase: 'Phase 2/5', text: '[Phase 2/5] SMTP Handshake: Probing STARTTLS downgrade resistance on Port 25/587...' },
      { phase: 'Phase 3/5', text: '[Phase 3/5] Cryptographic Audit: Validating X.509 chain, SANs, and key lengths...' },
      { phase: 'Phase 4/5', text: '[Phase 4/5] Cipher Suite Assessment: Checking Forward Secrecy & Post-Quantum (ML-KEM-768/Kyber)...' },
      { phase: 'Phase 5/5', text: '[Phase 5/5] AI Risk Engine: Synthesizing CVSS risk scores and auto-remediations...' }
    ];

    // Stream logs progressively
    for (let i = 0; i < phases.length; i++) {
      setCurrentPhaseText(phases[i].phase);
      addLog(phases[i].phase, phases[i].text, 'info');
      await new Promise((r) => setTimeout(r, 240));
    }

    try {
      const result = await scanDomain(target);
      setScanData(result.data);
      setScanState('SUCCESS');

      if (result.isFallback) {
        setIsSimulatedMode(true);
        setToastMessage('Simulation Mode: Displaying Forensic Telemetry');
        addLog('RESULT', `Scan completed via offline simulator for ${target}. Score: ${result.data.score}/100`, 'warn');
      } else {
        setIsSimulatedMode(false);
        setBackendOnline(true);
        addLog('RESULT', `Scan completed via live FastAPI backend. Score: ${result.data.score}/100`, 'success');
      }
    } catch (err: any) {
      setScanState('ERROR');
      const fallback = getMockScanData(target);
      setScanData(fallback);
      setIsSimulatedMode(true);
      setToastMessage('Simulation Mode: Displaying Forensic Telemetry');
      addLog('ERROR', `Scan error (${err?.message || 'unknown'}). Loaded local fallback.`, 'error');
    } finally {
      setCurrentPhaseText('');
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
    a.download = `aegiscrypta_forensic_payload_${(scanData.domain || 'capture').replace(/\./g, '_')}_${Date.now()}.json`;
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
            <span className="text-cyan-300 font-semibold">{scanData.domain}</span>
            <span className="text-slate-600">|</span>
            <span className="text-slate-400">Score:</span>
            <span className="text-emerald-400 font-bold">{scanData.score}/100</span>
            <span className="text-slate-600">|</span>
            <span className="text-slate-500 font-mono text-[11px]">
              Last Audit: {new Date(scanData.scanned_at).toLocaleString()}
            </span>
          </div>

          <div className="toolbar-buttons-group">
            <button
              onClick={handleExportPdf}
              disabled={isExportingPdf}
              className="export-action-btn primary"
              title="Download or Print Defense Dossier PDF Report"
            >
              {isExportingPdf ? (
                <RefreshCw size={14} className="spinning" />
              ) : (
                <Download size={14} />
              )}
              <span>{isExportingPdf ? 'Generating PDF...' : 'Export Forensic PDF Report'}</span>
            </button>

            <button
              onClick={handleExportJson}
              className="export-action-btn"
              title="Download Raw JSON Scan Payload"
            >
              <FileJson size={14} className="text-cyan-400" />
              <span>Download JSON Payload</span>
            </button>
          </div>
        </div>

        {activeMode === 'domain' ? (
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
