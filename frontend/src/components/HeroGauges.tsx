import React from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  Zap,
  Lock,
  Cpu,
  AlertTriangle,
  Radio,
  FileCheck,
  CheckCircle2,
  XCircle,
  HelpCircle
} from 'lucide-react';
import { FindingSeverity, ScanResponse } from '../types';

interface HeroGaugesProps {
  data: ScanResponse;
  onSelectSeverity?: (sev: FindingSeverity | 'ALL') => void;
  selectedSeverity?: FindingSeverity | 'ALL';
}

export const HeroGauges: React.FC<HeroGaugesProps> = ({
  data,
  onSelectSeverity,
  selectedSeverity
}) => {
  const score = Math.max(0, Math.min(100, data.score));
  
  // Grade calculation with exact semantic mappings
  const getGradeInfo = (score: number) => {
    if (score >= 90) return { grade: 'A+', label: 'POSTURE HARDENED', color: '#10b981', ringClass: 'ring-emerald', glowColor: 'rgba(16, 185, 129, 0.45)' };
    if (score >= 80) return { grade: 'A', label: 'STRONGLY DEFENDED', color: '#10b981', ringClass: 'ring-emerald', glowColor: 'rgba(16, 185, 129, 0.45)' };
    if (score >= 65) return { grade: 'B', label: 'MODERATE EXPOSURE', color: '#f59e0b', ringClass: 'ring-amber', glowColor: 'rgba(245, 158, 11, 0.45)' };
    if (score >= 50) return { grade: 'C', label: 'ELEVATED RISK', color: '#f59e0b', ringClass: 'ring-amber', glowColor: 'rgba(245, 158, 11, 0.45)' };
    return { grade: 'F', label: 'CRITICAL FAILURE', color: '#f43f5e', ringClass: 'ring-rose', glowColor: 'rgba(244, 63, 94, 0.45)' };
  };

  const gradeInfo = getGradeInfo(score);

  // SVG circular gauge math
  const radius = 42;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (score / 100) * circumference;

  // Counts of findings
  const findings = data.prioritized_findings || [];
  const criticalCount = findings.filter((f) => f.severity === 'CRITICAL').length;
  const highCount = findings.filter((f) => f.severity === 'HIGH').length;
  const mediumCount = findings.filter((f) => f.severity === 'MEDIUM').length;
  const lowCount = findings.filter((f) => f.severity === 'LOW').length;

  // PQC analysis from cipher and host data
  const hasPqc = data.crypto_posture?.protocols_audited.some((p) =>
    (p.tls_handshake?.cipher?.key_exchange || '').toLowerCase().includes('kyber') ||
    (p.tls_handshake?.cipher?.key_exchange || '').toLowerCase().includes('ml-kem')
  );

  // Transport checks
  const mtaStsCheck = data.checks.find((c) => c.name === 'MTA-STS');
  const daneCheck = data.checks.find((c) => c.name.includes('DANE') || c.name.includes('TLSA'));
  const mxCheck = data.checks.find((c) => c.name.includes('STARTTLS') || c.name === 'MX & STARTTLS');
  const dmarcCheck = data.checks.find((c) => c.name === 'DMARC');

  const starttlsActive = data.crypto_posture?.protocols_audited.some(
    (p) => p.starttls_negotiated
  ) ?? (mxCheck?.status === 'pass' || mxCheck?.status === 'warn');

  const tls13Active = data.crypto_posture?.protocols_audited.some(
    (p) => p.tls_handshake?.negotiated_version === 'TLS 1.3'
  );

  return (
    <section className="hero-gauges-grid" aria-label="Security Posture Summary">
      {/* 1. Cryptographic Security Score Gauge */}
      <div className="hero-card gauge-primary-card p-5">
        <div className="hero-card-header">
          <div className="hero-card-title-group">
            <ShieldCheck size={16} className="text-indigo-400" />
            <h2 className="hero-card-title">Cryptographic Posture Score</h2>
          </div>
          <span className="hero-target-pill font-mono">{data.domain}</span>
        </div>

        <div className="gauge-body">
          <div className="svg-gauge-wrapper">
            <svg className="circular-gauge-svg" width="120" height="120" viewBox="0 0 100 100">
              {/* Background Track */}
              <circle
                className="gauge-bg-circle"
                cx="50"
                cy="50"
                r={radius}
                strokeWidth="8"
                fill="transparent"
              />
              {/* Progress Value with Glowing Filter */}
              <circle
                className="gauge-progress-circle"
                cx="50"
                cy="50"
                r={radius}
                strokeWidth="8"
                stroke={gradeInfo.color}
                fill="transparent"
                strokeDasharray={circumference}
                strokeDashoffset={strokeDashoffset}
                strokeLinecap="round"
                style={{ filter: `drop-shadow(0 0 7px ${gradeInfo.glowColor})` }}
                transform="rotate(-90 50 50)"
              />
            </svg>
            <div className="gauge-center-content">
              <span className="gauge-number font-mono">{score}</span>
              <span className="gauge-max">/100</span>
            </div>
          </div>

          <div className="gauge-metadata">
            <div className="grade-badge-container">
              <span className={`posture-grade-badge ${gradeInfo.ringClass}`}>
                {gradeInfo.grade}
              </span>
              <span className="posture-grade-label">{gradeInfo.label}</span>
            </div>
            <div className="posture-meta-details font-mono text-xs text-slate-400">
              <span>Scanned: {new Date(data.scanned_at).toLocaleTimeString()}</span>
              <span className="text-slate-500">RFC 8996 & NIST SP 800-52r2</span>
            </div>
          </div>
        </div>
      </div>

      {/* 2. PQC Readiness Tile */}
      <div className="hero-card pqc-tile-card">
        <div className="hero-card-header">
          <div className="hero-card-title-group">
            <Cpu size={16} className="text-cyan-400" />
            <h2 className="hero-card-title">Post-Quantum Cryptography</h2>
          </div>
          <span className={`status-micro-badge ${hasPqc ? 'cyan' : score > 70 ? 'amber' : 'rose'}`}>
            {hasPqc ? 'ML-KEM Hybrid' : score > 70 ? 'Classical (Transition)' : 'Vulnerable'}
          </span>
        </div>

        <div className="tile-content-body">
          <div className="pqc-status-visual">
            <div className="pqc-metric-row">
              <span className="metric-term">Quantum Threat Defense:</span>
              <span className={`font-mono text-xs font-semibold ${hasPqc ? 'text-cyan-300' : 'text-amber-400'}`}>
                {hasPqc ? 'NIST FIPS 203 (ML-KEM)' : 'Harvest-Now-Decrypt-Later Risk'}
              </span>
            </div>
            <div className="quantum-bar-track">
              <div
                className={`quantum-bar-fill ${hasPqc ? 'pqc-ready' : score > 70 ? 'pqc-partial' : 'pqc-danger'}`}
                style={{ width: hasPqc ? '95%' : score > 70 ? '55%' : '20%' }}
              />
            </div>
          </div>

          <div className="pqc-specs-grid font-mono text-xs">
            <div className="spec-item">
              <span className="spec-label">Key Exchange:</span>
              <span className="spec-val text-slate-200">
                {hasPqc ? 'X25519 + ML-KEM-768' : 'Classical ECDHE / RSA'}
              </span>
            </div>
            <div className="spec-item">
              <span className="spec-label">Algorithm Curve:</span>
              <span className="spec-val text-slate-200">
                {hasPqc ? 'Kyber / Lattice' : 'secp256r1 / X25519'}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* 3. Transport Armor Tile */}
      <div className="hero-card transport-armor-card">
        <div className="hero-card-header">
          <div className="hero-card-title-group">
            <Lock size={16} className="text-emerald-400" />
            <h2 className="hero-card-title">Transport Security Armor</h2>
          </div>
          <span className="status-micro-badge emerald">
            {tls13Active ? 'TLS 1.3 Active' : 'TLS 1.2 Baseline'}
          </span>
        </div>

        <div className="tile-content-body">
          <div className="transport-checklist">
            <div className="transport-check-row">
              <div className="check-ident">
                <span className="font-semibold text-slate-200">STARTTLS Negotiation:</span>
              </div>
              <span className={`font-mono text-xs flex items-center gap-1 ${starttlsActive ? 'text-emerald-400' : 'text-rose-400'}`}>
                {starttlsActive ? <CheckCircle2 size={13} /> : <XCircle size={13} />}
                {starttlsActive ? 'Enforced' : 'Missing / Insecure'}
              </span>
            </div>

            <div className="transport-check-row">
              <div className="check-ident">
                <span className="font-semibold text-slate-200">MTA-STS Policy:</span>
              </div>
              <span className={`font-mono text-xs flex items-center gap-1 ${mtaStsCheck?.status === 'pass' ? 'text-emerald-400' : 'text-amber-400'}`}>
                {mtaStsCheck?.status === 'pass' ? <CheckCircle2 size={13} /> : <AlertTriangle size={13} />}
                {mtaStsCheck?.status === 'pass' ? 'Mode: Enforce' : 'Testing / Missing'}
              </span>
            </div>

            <div className="transport-check-row">
              <div className="check-ident">
                <span className="font-semibold text-slate-200">DANE / TLSA (DNSSEC):</span>
              </div>
              <span className={`font-mono text-xs flex items-center gap-1 ${daneCheck?.status === 'pass' ? 'text-emerald-400' : 'text-rose-400'}`}>
                {daneCheck?.status === 'pass' ? <CheckCircle2 size={13} /> : <XCircle size={13} />}
                {daneCheck?.status === 'pass' ? 'Pinned (RFC 6698)' : 'Unpublished'}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* 4. Attack Surface Tile */}
      <div className="hero-card attack-surface-card">
        <div className="hero-card-header">
          <div className="hero-card-title-group">
            <ShieldAlert size={16} className="text-rose-400" />
            <h2 className="hero-card-title">Attack Surface Findings</h2>
          </div>
          <span className="text-xs text-slate-400 font-mono">
            {findings.length} total issue{findings.length !== 1 ? 's' : ''}
          </span>
        </div>

        <div className="tile-content-body">
          <div className="vulnerability-count-grid" role="group" aria-label="Filter findings by severity">
            <button
              onClick={() => onSelectSeverity && onSelectSeverity(selectedSeverity === 'CRITICAL' ? 'ALL' : 'CRITICAL')}
              className={`vuln-count-btn critical ${selectedSeverity === 'CRITICAL' ? 'active-filter' : ''}`}
              title="Click to toggle Critical findings"
            >
              <span className="vuln-count-num font-mono">{criticalCount}</span>
              <span className="vuln-count-label">Critical</span>
            </button>

            <button
              onClick={() => onSelectSeverity && onSelectSeverity(selectedSeverity === 'HIGH' ? 'ALL' : 'HIGH')}
              className={`vuln-count-btn high ${selectedSeverity === 'HIGH' ? 'active-filter' : ''}`}
              title="Click to toggle High findings"
            >
              <span className="vuln-count-num font-mono">{highCount}</span>
              <span className="vuln-count-label">High</span>
            </button>

            <button
              onClick={() => onSelectSeverity && onSelectSeverity(selectedSeverity === 'MEDIUM' ? 'ALL' : 'MEDIUM')}
              className={`vuln-count-btn medium ${selectedSeverity === 'MEDIUM' ? 'active-filter' : ''}`}
              title="Click to toggle Medium findings"
            >
              <span className="vuln-count-num font-mono">{mediumCount}</span>
              <span className="vuln-count-label">Medium</span>
            </button>

            <button
              onClick={() => onSelectSeverity && onSelectSeverity(selectedSeverity === 'LOW' ? 'ALL' : 'LOW')}
              className={`vuln-count-btn low ${selectedSeverity === 'LOW' ? 'active-filter' : ''}`}
              title="Click to toggle Low findings"
            >
              <span className="vuln-count-num font-mono">{lowCount}</span>
              <span className="vuln-count-label">Low</span>
            </button>
          </div>

          <div className="attack-surface-footer">
            <span className="text-xs text-slate-400">
              {criticalCount > 0
                ? 'High-priority vulnerabilities demand immediate remediation'
                : 'Zero critical exploitable vectors identified'}
            </span>
          </div>
        </div>
      </div>
    </section>
  );
};
