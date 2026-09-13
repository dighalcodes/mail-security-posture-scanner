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
  CheckCircle2,
  Download,
  Terminal,
  Activity,
  Network
} from 'lucide-react';

interface FooterProps {
  onExportJson?: () => void;
}

type ModalType = 'nist' | 'mta-sts' | 'tls-rpt' | 'pqc' | null;

export const Footer: React.FC<FooterProps> = ({ onExportJson }) => {
  const [activeModal, setActiveModal] = useState<ModalType>(null);

  const handleExportClick = () => {
    if (onExportJson) {
      onExportJson();
    } else {
      const payload = {
        platform: 'AegisCrypta ESPM Forensics Engine',
        specification: 'NTRO Defense Mail Standards',
        timestamp: new Date().toISOString(),
        team: 'Team Zero Gravity',
        compliance: ['FIPS 203 (ML-KEM-768)', 'RFC 8461 (MTA-STS)', 'RFC 8460 (TLS-RPT)', 'NIST SP 800-52r2']
      };
      const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `aegiscrypta-session-audit-${Date.now()}.json`;
      a.click();
      URL.revokeObjectURL(url);
    }
  };

  return (
    <>
      <footer className="enterprise-soc-footer border-t" aria-label="Institutional Defense Footer">
        <div className="footer-content-grid max-w-7xl mx-auto px-6 py-10 grid grid-cols-1 md:grid-cols-3 gap-8">
          {/* Column 1: Platform Identity & Standards */}
          <div className="footer-col col-identity flex flex-col justify-between">
            <div>
              <div className="footer-brand-title flex items-center gap-2">
                <ShieldCheck size={18} className="text-emerald-500 shrink-0" />
                <span className="font-extrabold tracking-wider font-mono text-sm leading-none">
                  AEGISCRYPTA FORENSICS ENGINE
                </span>
              </div>
              <p className="footer-brand-desc text-xs mt-2 leading-relaxed">
                Architected to National Technical Research Organisation (NTRO) Standards for Defense Secure Mail Communications.
              </p>
            </div>
            <div className="sih-meta-card p-3 rounded-lg border mt-4">
              <span className="font-mono text-xs font-bold text-emerald-500 block mb-1">
                SIH2026159
              </span>
              <p className="text-xs leading-relaxed opacity-90">
                Problem Statement SIH2026159: AI-Assisted Cryptographic Security Posture Assessment for Secure Mail Communications.
              </p>
            </div>
          </div>

          {/* Column 2: Interactive Forensic & Compliance Links */}
          <div className="footer-col col-compliance">
            <span className="col-label font-mono text-[11px] font-bold uppercase tracking-wider block mb-3 opacity-60">
              Interactive Forensic &amp; Compliance Matrix
            </span>
            <ul className="space-y-2.5 text-xs font-mono">
              <li>
                <button
                  type="button"
                  onClick={() => setActiveModal('nist')}
                  className="footer-interactive-link flex items-center gap-2 text-left w-full p-2 rounded-md border transition-all cursor-pointer group"
                >
                  <FileCheck size={14} className="text-emerald-500 shrink-0 group-hover:scale-110 transition-transform" />
                  <span className="font-semibold">NIST SP 800-52r2 Guidelines</span>
                </button>
              </li>
              <li>
                <button
                  type="button"
                  onClick={() => setActiveModal('mta-sts')}
                  className="footer-interactive-link flex items-center gap-2 text-left w-full p-2 rounded-md border transition-all cursor-pointer group"
                >
                  <Lock size={14} className="text-indigo-500 shrink-0 group-hover:scale-110 transition-transform" />
                  <span className="font-semibold">RFC 8461 (MTA-STS) Specification</span>
                </button>
              </li>
              <li>
                <button
                  type="button"
                  onClick={() => setActiveModal('tls-rpt')}
                  className="footer-interactive-link flex items-center gap-2 text-left w-full p-2 rounded-md border transition-all cursor-pointer group"
                >
                  <Activity size={14} className="text-amber-500 shrink-0 group-hover:scale-110 transition-transform" />
                  <span className="font-semibold">RFC 8460 (TLS-RPT) Telemetry</span>
                </button>
              </li>
              <li>
                <button
                  type="button"
                  onClick={() => setActiveModal('pqc')}
                  className="footer-interactive-link flex items-center gap-2 text-left w-full p-2 rounded-md border transition-all cursor-pointer group"
                >
                  <Cpu size={14} className="text-cyan-500 shrink-0 group-hover:scale-110 transition-transform" />
                  <span className="font-semibold">Post-Quantum Cryptography (FIPS 203 ML-KEM) Matrix</span>
                </button>
              </li>
            </ul>
          </div>

          {/* Column 3: Developer & System Telemetry */}
          <div className="footer-col col-engineering flex flex-col justify-between">
            <div>
              <span className="col-label font-mono text-[11px] font-bold uppercase tracking-wider block mb-2 opacity-60">
                Engineering &amp; Governance
              </span>
              <p className="text-xs">
                Engineered by <strong className="font-bold text-emerald-500">Team Zero Gravity</strong>
              </p>
              <p className="text-xs font-mono mt-1 opacity-70">
                Real-time Cryptographic Compliance Verification • © 2026
              </p>
            </div>

            <div className="footer-actions flex flex-col gap-2 mt-4">
              <a
                href="http://localhost:8000/docs"
                target="_blank"
                rel="noreferrer"
                className="footer-cta-btn flex items-center justify-center gap-2 px-3 py-2 rounded-md border text-xs font-mono font-medium transition-all"
                title="View FastAPI Swagger Interactive Documentation"
              >
                <Code size={13} className="text-indigo-400 shrink-0" />
                <span>View Live System Telemetry / API Swagger</span>
                <ExternalLink size={11} className="opacity-60" />
              </a>

              <button
                type="button"
                onClick={handleExportClick}
                className="footer-cta-btn flex items-center justify-center gap-2 px-3 py-2 rounded-md border text-xs font-mono font-medium transition-all cursor-pointer"
                title="Export complete session forensic data in JSON format"
              >
                <Download size={13} className="text-cyan-400 shrink-0" />
                <span>Export Global Audit Log (JSON)</span>
              </button>
            </div>
          </div>
        </div>
      </footer>

      {/* Forensic / Compliance Modals */}
      {activeModal && (
        <div className="settings-modal-backdrop fixed inset-0 z-50 flex items-center justify-center p-4" onClick={() => setActiveModal(null)}>
          <div
            className="settings-modal-dialog max-w-xl w-full rounded-xl border p-6 shadow-2xl relative"
            onClick={(e) => e.stopPropagation()}
            role="dialog"
          >
            {/* Modal Header */}
            <div className="flex items-center justify-between pb-3 border-b mb-4">
              <div className="flex items-center gap-2.5">
                {activeModal === 'nist' && <FileCheck size={18} className="text-emerald-500" />}
                {activeModal === 'mta-sts' && <Lock size={18} className="text-indigo-500" />}
                {activeModal === 'tls-rpt' && <Activity size={18} className="text-amber-500" />}
                {activeModal === 'pqc' && <Cpu size={18} className="text-cyan-500" />}
                <h3 className="font-bold text-sm">
                  {activeModal === 'nist' && 'NIST SP 800-52r2 Cryptographic Standard'}
                  {activeModal === 'mta-sts' && 'RFC 8461 (MTA-STS) Specification'}
                  {activeModal === 'tls-rpt' && 'RFC 8460 (TLS-RPT) Telemetry Framework'}
                  {activeModal === 'pqc' && 'FIPS 203 ML-KEM Post-Quantum Matrix'}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => setActiveModal(null)}
                className="p-1 rounded-md hover:bg-slate-200/50 dark:hover:bg-slate-800 transition-colors cursor-pointer"
              >
                <X size={16} />
              </button>
            </div>

            {/* Modal Content */}
            <div className="space-y-3 text-xs leading-relaxed">
              {activeModal === 'nist' && (
                <>
                  <p>
                    NIST Special Publication 800-52 Revision 2 mandates rigorous baseline parameters for Transport Layer Security (TLS) implementations across federal and defense environments:
                  </p>
                  <div className="p-3 rounded-md border font-mono space-y-1.5 mt-2 bg-slate-50 dark:bg-slate-900/60">
                    <div className="text-emerald-600 dark:text-emerald-400 font-semibold">• Mandatory: TLS 1.3 (RFC 8446) / Conditional: TLS 1.2 (RFC 5246)</div>
                    <div className="text-rose-600 dark:text-rose-400">• Strict Ban: SSLv2, SSLv3, TLS 1.0, TLS 1.1</div>
                    <div>• Forward Secrecy: Mandatory ECDHE / DHE key exchanges</div>
                    <div>• Prohibited: Static RSA key transport, 3DES, RC4, CBC-mode ciphers</div>
                  </div>
                </>
              )}

              {activeModal === 'mta-sts' && (
                <>
                  <p>
                    RFC 8461 (SMTP MTA Strict Transport Security) enables domains to declare their ability to receive TLS-secured connections and enforce valid certificate validation:
                  </p>
                  <div className="p-3 rounded-md border font-mono space-y-1.5 mt-2 bg-slate-50 dark:bg-slate-900/60">
                    <div>• DNS Record: Published at <code className="font-bold">_mta-sts.domain.com</code> (v=STSv1)</div>
                    <div>• HTTPS Policy: Hosted at <code className="font-bold">https://mta-sts.domain.com/.well-known/mta-sts.txt</code></div>
                    <div className="text-emerald-600 dark:text-emerald-400 font-semibold">• Enforcement Modes: 'enforce' (strict TLS requirement), 'testing', 'none'</div>
                    <div>• Mitigates: Active Man-in-the-Middle (MitM) &amp; STRIPTLS downgrade attacks</div>
                  </div>
                </>
              )}

              {activeModal === 'tls-rpt' && (
                <>
                  <p>
                    RFC 8460 (SMTP TLS Reporting) establishes an automated telemetry loop for receiving mail transport failure reports:
                  </p>
                  <div className="p-3 rounded-md border font-mono space-y-1.5 mt-2 bg-slate-50 dark:bg-slate-900/60">
                    <div>• DNS Record: Published at <code className="font-bold">_smtp._tls.domain.com</code></div>
                    <div>• Reporting Tags: <code className="font-bold">v=TLSRPTv1; rua=mailto:tls-reports@domain.com</code></div>
                    <div>• Forensic Feedback: Certificate expiration, handshake negotiation failures, and MitM tampering alerts</div>
                  </div>
                </>
              )}

              {activeModal === 'pqc' && (
                <>
                  <p>
                    NIST FIPS 203 Module-Lattice-Based Key-Encapsulation Mechanism (ML-KEM, formerly CRYSTALS-Kyber) ensures resilience against Quantum Cryptographically Relevant Computers (CRQC):
                  </p>
                  <div className="p-3 rounded-md border font-mono space-y-1.5 mt-2 bg-slate-50 dark:bg-slate-900/60">
                    <div className="text-cyan-600 dark:text-cyan-400 font-semibold">• Primary Standard: ML-KEM-768 (Security Category 3, AES-192 equivalent)</div>
                    <div>• Hybrid Posture: Dual X25519 + ML-KEM-768 key exchange per RFC 9370</div>
                    <div>• Threat Model Defense: Eliminates "Store Now, Decrypt Later" (SNDL) adversary harvesting</div>
                  </div>
                </>
              )}
            </div>

            {/* Modal Footer */}
            <div className="pt-4 mt-4 border-t flex justify-end">
              <button
                type="button"
                onClick={() => setActiveModal(null)}
                className="px-4 py-1.5 rounded-md bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900 text-xs font-semibold cursor-pointer"
              >
                Dismiss
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
};
