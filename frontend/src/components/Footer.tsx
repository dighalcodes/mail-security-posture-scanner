import React, { useState } from 'react';
import {
  ShieldCheck,
  ExternalLink,
  BookOpen,
  Code,
  FileCheck,
  X,
  Lock,
  Cpu,
  CheckCircle2
} from 'lucide-react';

export const Footer: React.FC = () => {
  const [activeModal, setActiveModal] = useState<'docs' | 'nist' | null>(null);

  return (
    <>
      <footer className="enterprise-soc-footer" aria-label="Institutional Defense Footer">
        <div className="footer-content-grid">
          {/* Left Column: Organization & Engine Identity */}
          <div className="footer-col left-col">
            <div className="footer-brand-title flex items-center gap-2">
              <ShieldCheck size={16} className="text-emerald-400" />
              <span className="font-bold tracking-wider text-slate-100 font-mono text-sm">
                AEGISCRYPTA FORENSICS ENGINE
              </span>
            </div>
            <p className="footer-brand-desc text-xs text-slate-400 mt-1">
              Designed for National Technical Research Organisation (NTRO) Standards & Defense Secure Communications.
            </p>
            <div className="footer-compliance-tag mt-2">
              <span className="font-mono text-[10px] text-cyan-400 bg-cyan-950/40 border border-cyan-800/40 px-2 py-0.5 rounded inline-block">
                FIPS 203 PQC Hybrid • RFC 8461 MTA-STS • RFC 6698 DANE
              </span>
            </div>
          </div>

          {/* Middle Column: Problem Statement Metadata */}
          <div className="footer-col middle-col">
            <span className="col-label font-mono text-[11px] text-slate-500 uppercase tracking-wider block mb-1">
              National Security Initiative
            </span>
            <div className="sih-meta-card p-2.5 rounded bg-[#0b0f19] border border-slate-800/80">
              <span className="font-mono text-xs font-semibold text-emerald-400 block mb-0.5">
                SIH2026159
              </span>
              <p className="text-xs text-slate-300 leading-relaxed">
                AI-Assisted Cryptographic Security Posture Assessment for Secure Mail Communications & Protocol Anomaly Detection.
              </p>
            </div>
          </div>

          {/* Right Column: Engineering Team & Quick Links */}
          <div className="footer-col right-col">
            <span className="col-label font-mono text-[11px] text-slate-500 uppercase tracking-wider block mb-1">
              Engineering & Governance
            </span>
            <p className="text-xs text-slate-300">
              Developed by <strong className="text-white">Team Doom Zero Gravity</strong>
            </p>
            <p className="text-xs text-slate-400 mt-0.5 font-mono text-[11px]">
              Real-time cryptographic compliance verification • Copyright © 2026
            </p>

            {/* Quick Status / External Links */}
            <div className="footer-quick-links mt-3 flex items-center flex-wrap gap-3">
              <button
                type="button"
                onClick={() => setActiveModal('docs')}
                className="footer-nav-link font-mono text-xs text-cyan-400 hover:text-cyan-300 flex items-center gap-1"
              >
                <BookOpen size={12} />
                <span>Forensic Docs</span>
              </button>

              <a
                href="http://localhost:8000/docs"
                target="_blank"
                rel="noreferrer"
                className="footer-nav-link font-mono text-xs text-indigo-400 hover:text-indigo-300 flex items-center gap-1"
                title="Open FastAPI Swagger Documentation"
              >
                <Code size={12} />
                <span>API Swagger (/docs)</span>
                <ExternalLink size={10} />
              </a>

              <button
                type="button"
                onClick={() => setActiveModal('nist')}
                className="footer-nav-link font-mono text-xs text-emerald-400 hover:text-emerald-300 flex items-center gap-1"
              >
                <FileCheck size={12} />
                <span>NIST SP 800-52r2</span>
              </button>
            </div>
          </div>
        </div>
      </footer>

      {/* Forensic Docs Modal */}
      {activeModal === 'docs' && (
        <div className="settings-modal-backdrop" onClick={() => setActiveModal(null)}>
          <div
            className="settings-modal-dialog max-w-xl"
            onClick={(e) => e.stopPropagation()}
            role="dialog"
          >
            <div className="settings-modal-header">
              <div className="flex items-center gap-2">
                <BookOpen size={18} className="text-cyan-400" />
                <h3 className="settings-modal-title">AegisCrypta Forensic Methodology</h3>
              </div>
              <button onClick={() => setActiveModal(null)} className="settings-close-btn">
                <X size={16} />
              </button>
            </div>
            <div className="settings-modal-body space-y-4 text-xs text-slate-300">
              <div className="p-3 bg-[#090d16] rounded border border-slate-800">
                <strong className="text-cyan-300 block mb-1 text-sm">1. Multi-Stage Cryptographic Pipeline</strong>
                <p>
                  AegisCrypta executes sequential live discovery across DNSSEC, MX records, opportunistic STARTTLS handshakes,
                  X.509 certificate validation, and cipher suite strength classification.
                </p>
              </div>

              <div className="p-3 bg-[#090d16] rounded border border-slate-800">
                <strong className="text-emerald-300 block mb-1 text-sm">2. AI-Driven Session Anomaly Detection</strong>
                <p>
                  Statistical session anomaly detectors evaluate negotiated ciphers, key sizes, and certificate expiration
                  against historical baselines to flag unauthorized protocol downgrades and downgrade attack vectors (e.g. STRIPTLS).
                </p>
              </div>

              <div className="p-3 bg-[#090d16] rounded border border-slate-800">
                <strong className="text-indigo-300 block mb-1 text-sm">3. Automated Policy Synthesis</strong>
                <p>
                  Directly outputs hardened BIND/Cloudflare DNS records, Postfix <code className="text-cyan-400 font-mono">main.cf</code>,
                  Exim, and Sendmail configurations to remediate vulnerabilities instantly.
                </p>
              </div>
            </div>
            <div className="settings-modal-footer">
              <button onClick={() => setActiveModal(null)} className="settings-done-btn">
                Dismiss
              </button>
            </div>
          </div>
        </div>
      )}

      {/* NIST Compliance Modal */}
      {activeModal === 'nist' && (
        <div className="settings-modal-backdrop" onClick={() => setActiveModal(null)}>
          <div
            className="settings-modal-dialog max-w-xl"
            onClick={(e) => e.stopPropagation()}
            role="dialog"
          >
            <div className="settings-modal-header">
              <div className="flex items-center gap-2">
                <FileCheck size={18} className="text-emerald-400" />
                <h3 className="settings-modal-title">NIST SP 800-52r2 & FIPS 203 Compliance</h3>
              </div>
              <button onClick={() => setActiveModal(null)} className="settings-close-btn">
                <X size={16} />
              </button>
            </div>
            <div className="settings-modal-body space-y-3 text-xs text-slate-300">
              <p>
                AegisCrypta benchmarks all mail transport nodes against NIST Special Publication 800-52 Revision 2
                (Guidelines for the Selection, Configuration, and Use of Transport Layer Security Implementations).
              </p>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-2 font-mono text-xs mt-2">
                <div className="p-2.5 bg-[#090d16] rounded border border-slate-800">
                  <span className="text-emerald-400 block font-semibold mb-1">Approved Protocols:</span>
                  <div>• TLS 1.3 (RFC 8446) - Mandatory</div>
                  <div>• TLS 1.2 (RFC 5246) - Conditional</div>
                  <div className="text-rose-400">• TLS 1.0/1.1 - Deprecated</div>
                </div>

                <div className="p-2.5 bg-[#090d16] rounded border border-slate-800">
                  <span className="text-cyan-400 block font-semibold mb-1">PQC Transition:</span>
                  <div>• ML-KEM-768 (Kyber)</div>
                  <div>• Dual X25519 Hybrid</div>
                  <div className="text-slate-400">• FIPS 203 Compliant</div>
                </div>
              </div>
            </div>
            <div className="settings-modal-footer">
              <button onClick={() => setActiveModal(null)} className="settings-done-btn">
                Dismiss
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
};
