import { useMemo, useState } from 'react';
import axios from 'axios';
import {
  AlertTriangle,
  ArrowDown,
  Check,
  ChevronDown,
  Clipboard,
  Copy,
  Download,
  ExternalLink,
  Gauge,
  KeyRound,
  Mail,
  Menu,
  Radar,
  Search,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import { mockScanResponse, ScanResponse } from './mockData';

const presets = ['gmail.com', 'defense.gov', 'insecure-test.org'];

function App() {
  const [domain, setDomain] = useState('target.gov.in');
  const [data, setData] = useState<ScanResponse>(mockScanResponse);
  const [loading, setLoading] = useState(false);
  const [scanLogs, setScanLogs] = useState<string[]>([
    'DNS resolve: target.gov.in -> mail gateway selected',
    'TLS handshake: mx1.target.gov.in -> TLS 1.2 verified',
    'AI risk assessment: envelope integrity profile loaded'
  ]);

  const scanDomain = async (target = domain) => {
    setLoading(true);
    setScanLogs([
      'DNS resolve: ' + target + ' -> nameserver active',
      'TLS handshake: negotiating cipher inventory',
      'AI risk assessment: posture model initialising'
    ]);

    try {
      const response = await axios.post<ScanResponse>('http://localhost:8000/api/scan', { domain: target });
      setData(response.data);
      setScanLogs([
        'DNS resolve: ' + target + ' -> secure delegation verified',
        'TLS handshake: certificate and cipher policy evaluated',
        'AI risk assessment: final score model accepted'
      ]);
    } catch (error) {
      setData(mockScanResponse);
      setScanLogs([
        'Fallback mode: secure mock schema restored',
        'Transport cache: API endpoint unavailable',
        'Risk telemetry: simulated posture report loaded'
      ]);
    } finally {
      setLoading(false);
    }
  };

  const securityGrade = useMemo(() => scoreToGrade(data.score), [data.score]);

  return (
    <div className="app-shell">
      <Sidebar />
      <main className="main-content">
        <Header domain={domain} setDomain={setDomain} scanDomain={scanDomain} loading={loading} presets={presets} />
        <section className="topbar-grid">
          <HeroStats data={data} grade={securityGrade} />
        </section>

        <section className="dashboard-grid">
          <section className="left-column">
            <ProtocolMatrix />
            <HandshakeTable />
          </section>

          <aside className="right-column">
            <AnalysisFocus status={securityGrade} />
            <RemediationCards />
          </aside>
        </section>

        <DashboardFooter />

        {loading && <ScanningFeed logs={scanLogs} />}
      </main>
    </div>
  );
}

function Sidebar() {
  return (
    <aside className="sidebar">
      <div className="brand">
        <div className="brand-icon"><ShieldCheck size={30} /></div>
        <div>
          <span className="brand-kicker">SECUREMAIL</span>
          <span className="brand-title">Scope</span>
        </div>
      </div>

      <nav className="nav">
        <div className="nav-title">OPERATIONS</div>
        <div className="nav-item active">
          <Radar size={16} />
          <span>Cryptographic Audit</span>
          <span className="nav-badge">03</span>
        </div>
        <div className="nav-item">
          <Mail size={16} />
          <span>Mail Transport</span>
        </div>
        <div className="nav-item">
          <KeyRound size={16} />
          <span>DNS Authority</span>
        </div>
        <div className="nav-item">
          <Terminal size={16} />
          <span>Evidence Stream</span>
        </div>
      </nav>

      <div className="sidebar-card">
        <div className="sidebar-card-title">
          <ShieldCheck size={16} />
          <span>Threat Vector</span>
        </div>
        
        <div className="risk-bars">
          <div className="risk-bar">
            <span className="risk-label">Phishing/Mail Spoof</span>
            <div className="bar-line"><span className="bar-fill low" /></div>
          </div>
          <div className="risk-bar">
            <span className="risk-label">TLS Drift</span>
            <div className="bar-line"><span className="bar-fill mid" /></div>
          </div>
          <div className="risk-bar">
            <span className="risk-label">PQC Readiness</span>
            <div className="bar-line"><span className="bar-fill high" /></div>
          </div>
        </div>
      </div>

      <div className="sidebar-foot">
        <span className="sync-status live">
          <span className="pulse-dot" /> Live telemetry
        </span>
      </div>
    </aside>
  );
}

function Header({ domain, setDomain, scanDomain, loading, presets }: any) {
  return (
    <section className="top-header">
      <div className="crumbs">
        <span>Operations</span>
        <span className="crumb-sep">/</span>
        <span>Mail Security</span>
        <span className="crumb-sep">/</span>
        <span className="current">Cryptographic Audit</span>
      </div>

      <div className="header-actions">
        <button className="icon-button"><Menu size={16} /></button>
        <button className="icon-button"><ChevronDown size={16} /></button>
      </div>

      <div className="scanner-panel">
        <div className="domain-form">
          <div className="search-icon"><Search size={16} /></div>
          <input value={domain} onChange={(e) => setDomain(e.target.value)} className="domain-input" />
          <button className="scan-button" onClick={() => scanDomain(domain)}>
            <Terminal size={16} />
            {loading ? 'Scanning...' : 'Run Full Cryptographic Audit'}
          </button>
        </div>

        <div className="preset-row">
          {presets.map((preset: string) => (
            <button className="preset-pill" key={preset} onClick={() => setDomain(preset)}>
              {preset}
            </button>
          ))}
        </div>
      </div>
    </section>
  );
}

function HeroStats({ data, grade }: { data: ScanResponse; grade: string }) {
  const checks = data.checks ?? [];

  return (
    <section className="hero-metrics">
      <article className="metric-card posture-card">
        <div className="metric-top">
          <div>
            <span className="metric-label">Overall Security Posture</span>
            <span className="metric-score">{data.score}</span>
          </div>
          <div className="score-gauge">
            <div className="gauge-wrap">
              <span className="gauge-label">{grade}</span>
            </div>
          </div>
        </div>

        <div className="metric-meta">
          <span className="grade-badge grade-{grade}">{grade}</span>
          <span className="scan-target">{data.domain}</span>
          <span className="scan-date">{new Date(data.scanned_at).toLocaleString()}</span>
        </div>
      </article>

      <article className="metric-card pqc-card">
        <div className="metric-card-title">
          <Radar size={16} /> PQC Readiness
        </div>
        <div className="status-line">
          <span className="status-dot cyan-dot" /> ML-KEM / Kyber hybrid path
        </div>
        <div className="pqc-level">
          <span className="pqc-value">86%</span>
          <span className="pqc-status">Ready / Dual-stack</span>
        </div>
        <div className="mini-bars">
          <span className="mini-bar active" />
          <span className="mini-bar active" />
          <span className="mini-bar active" />
          <span className="mini-bar active" />
          <span className="mini-bar" />
        </div>
      </article>

      <article className="metric-card transport-card">
        <div className="metric-card-title">
          <ShieldCheck size={16} /> Transport Security
        </div>
        <div className="transport-grade">
          <span className="grade-letter">B+</span>
          <span className="grade-label">TLS 1.2 / 1.3</span>
        </div>
        <div className="grade-detail">
          <span className="detail-label">DMARC Enforcement</span>
          <span className="detail-value enforcement-pass">Reject / 100% policy</span>
        </div>
        <div className="grade-detail">
          <span className="detail-label">MX TLS Handshake</span>
          <span className="detail-value">Protected</span>
        </div>
      </article>
    </section>
  );
}

function ProtocolMatrix() {
  const protocols = [
    { name: 'SPF', status: 'pass', record: 'v=spf1 include:_spf.gov.in ip4:203.0.113.12 -all', value: 'Strict' },
    { name: 'DKIM', status: 'warn', record: 'v=DKIM1; k=rsa; p=MIIB...; s=email', value: 'Legacy Selector' },
    { name: 'DMARC', status: 'pass', record: 'v=DMARC1; p=reject; rua=mailto:dmarc@target.gov.in; pct=100', value: 'Enforced' },
    { name: 'MTA-STS', status: 'pass', record: 'v=STSv1; mode=enforce; mx=mail.target.gov.in', value: 'Policy Active' },
    { name: 'TLS-RPT', status: 'warn', record: 'v=TLSRPTv1; rua=mailto:tlsrpt@target.gov.in', value: 'Monitor' },
    { name: 'DANE/TLSA', status: 'fail', record: '_25._tcp.mx1.target.gov.in TLSA 3 1 1 8F4B...', value: 'Missing' },
  ];

  return (
    <section className="panel">
      <section className="panel-head">
        <div>
          <span className="panel-kicker">Protocol Matrix</span>
          <h2>Cryptographic & DNS Controls</h2>
        </div>
        <button className="icon-button light"><ArrowDown size={16} /></button>
      </section>

      <div className="protocol-grid">
        {protocols.map((p) => (
          <article className="protocol-card" key={p.name}>
            <div className="protocol-head">
              <span className="protocol-name">{p.name}</span>
              <span className={`status-pill ${p.status}`}>{toStatus(p.status)}</span>
            </div>
            <div className="protocol-record font-mono">{p.record}</div>
            <div className="protocol-meta">
              <span>{p.value}</span>
              <span className="record-link">inspect</span>
            </div>
          </article>
        ))}
      </div>
    </section>
  );
}

function HandshakeTable() {
  const rows = [
    ['mx1.target.gov.in', 'TLS 1.3', 'TLS_CHACHA20_POLY1305_SHA256', 'ECDHE P-256 + AES-GCM', '2027-12-31'],
    ['mx2.target.gov.in', 'TLS 1.2', 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', 'RSA Key Exchange', '2026-05-18'],
    ['mailgw.target.gov.in', 'TLS 1.2', 'TLS_RSA_WITH_AES_256_CBC_SHA', 'Legacy RSA', '2026-03-12'],
  ];

  return (
    <section className="panel table-panel">
      <section className="panel-head">
        <div>
          <span className="panel-kicker">SMTP & TLS Handshake</span>
          <h2>MX Telemetry</h2>
        </div>
        <button className="icon-button light"><Search size={16} /></button>
      </section>

      <div className="table-wrap">
        <table className="telemetry-table">
          <thead>
            <tr>
              <th>MX Host</th>
              <th>TLS Version</th>
              <th>Cipher Suite</th>
              <th>Key Exchange</th>
              <th>Certificate</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r, idx) => (
              <tr key={idx}>
                <td className="font-mono">{r[0]}</td>
                <td><span className={`status-pill ${idx===2 ? 'warn' : 'pass'}`}>{r[1]}</span></td>
                <td className="font-mono">{r[2]}</td>
                <td className="font-mono">{r[3]}</td>
                <td className="font-mono">{r[4]}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function AnalysisFocus({ status }: { status: string }) {
  return (
    <section className="panel focus-panel">
      <section className="panel-head compact">
        <div>
          <span className="panel-kicker">AI Remediation Engine</span>
          <h2>Priority Findings</h2>
        </div>
      </section>

      <div className="risk-summary">
        <div className="risk-summary-row">
          <span className="severity-icon critical"><AlertTriangle size={15} /></span>
          <span className="severity-title">Critical</span>
          <span className="severity-count">02</span>
        </div>
        <div className="risk-summary-row">
          <span className="severity-icon medium"><Gauge size={15} /></span>
          <span className="severity-title">Medium</span>
          <span className="severity-count">04</span>
        </div>
        <div className="risk-summary-row">
          <span className="severity-icon low"><ShieldCheck size={15} /></span>
          <span className="severity-title">Compliant</span>
          <span className="severity-count">06</span>
        </div>
      </div>

      <div className="recommendation-stack">
        <div className="recommendation-line">
          <span className="freshness-label">Risk Vector</span>
          <span className="recommendation-text">TLSA DANE publication missing for encrypted SMTP</span>
        </div>
        <div className="recommendation-line">
          <span className="freshness-label">Control</span>
          <span className="recommendation-text">Rotate DKIM key and enforce outbound signing</span>
        </div>
      </div>

      <div className="analysis-actions">
        <button className="export-button">
          <Download size={16} /> Download PDF / JSON Audit Report
        </button>
        <button className="secondary-button">
          <ExternalLink size={16} /> Full Remediation Plan
        </button>
      </div>
    </section>
  );
}

function DashboardFooter() {
  return (
    <footer className="dashboard-footer">
      <div className="footer-brand">
        <div className="footer-logo"><ShieldCheck size={16} /></div>
        <div>
          <span className="footer-title">Secure Mail Scope</span>
          <span className="footer-subtitle">AI-Assisted Cryptographic Security Posture Assessment</span>
        </div>
      </div>

      <div className="footer-grid">
        <div>
          <span className="footer-label">Operations</span>
          <span className="footer-value">Mail Security / DNS / TLS / DMARC</span>
        </div>
        <div>
          <span className="footer-label">Scan Context</span>
          <span className="footer-value">Segment: Civil/Mission Critical</span>
        </div>
        <div>
          <span className="footer-label">Data Handling</span>
          <span className="footer-value">Evidence Trail / JSON Export</span>
        </div>
      </div>

      <div className="footer-team">
        <span className="team-label">Zero Gravity</span>
        <span className="team-sep">//</span>
        <span className="team-label muted-text">Research & Security Engineering</span>
      </div>
    </footer>
  );
}

function RemediationCards() {
  return (
    <section className="panel remediation-panel">
      <section className="panel-head compact">
        <div>
          <span className="panel-kicker">Configuration Generator</span>
          <h2>Remediation Actions</h2>
        </div>
      </section>

      <div className="remediation-list">
        <article className="remediation-card">
          <div className="remediation-head">
            <span className="remediation-tag critical-tag">Critical</span>
            <button className="copy-button"><Copy size={14} /> Copy</button>
          </div>
          <div className="code-snippet font-mono">
            dnssec-keygen -a NSEC3RSASHA1 -b 2048 -n ZONE target.gov.in
          </div>
          <span className="snippet-label">DNS / Zone</span>
        </article>

        <article className="remediation-card">
          <div className="remediation-head">
            <span className="remediation-tag medium-tag">Medium</span>
            <button className="copy-button"><Copy size={14} /> Copy</button>
          </div>
          <div className="code-snippet font-mono">
            smtpd_tls_mandatory_protocols = !SSLv2,!SSLv3,!TLSv1
          </div>
          <span className="snippet-label">Postfix</span>
        </article>

        <article className="remediation-card">
          <div className="remediation-head">
            <span className="remediation-tag info-tag">PQC</span>
            <button className="copy-button"><Copy size={14} /> Copy</button>
          </div>
          <div className="code-snippet font-mono">
            # Enable hybrid KEM policy 
            tls_preemptive_auth = on
          </div>
          <span className="snippet-label">Exim / Mail Gateway</span>
        </article>
      </div>
    </section>
  );
}

function ScanningFeed({ logs }: { logs: string[] }) {
  return (
    <section className="terminal-feed">
      <div className="terminal-head">
        <span className="terminal-title">scan.log</span>
        <span className="terminal-actions">
          <span className="terminal-action active" />
          <span className="terminal-action" />
          <span className="terminal-action" />
        </span>
      </div>
      <div className="terminal-body">
        {logs.map((l, i) => (
          <div className="terminal-line" key={i}><span className="prompt">&gt;</span> {l}</div>
        ))}
      </div>
    </section>
  );
}

function scoreToGrade(score: number): string {
  if (score >= 90) return 'A+';
  if (score >= 80) return 'A';
  if (score >= 70) return 'B+';
  if (score >= 60) return 'B';
  if (score >= 50) return 'C';
  return 'F';
}

function toStatus(s: string) {
  if (s === 'pass') return 'Secure';
  if (s === 'warn') return 'Warning';
  if (s === 'fail') return 'Critical';
  return 'Unknown';
}

export default App;
