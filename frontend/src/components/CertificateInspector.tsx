import React, { useState } from 'react';
import {
  FileText,
  Calendar,
  ShieldCheck,
  AlertTriangle,
  Clock,
  Key,
  Globe,
  Layers,
  CheckCircle2,
  XCircle,
  Copy,
  Check
} from 'lucide-react';
import { CertificateInfo, ScanResponse } from '../types';

interface CertificateInspectorProps {
  data: ScanResponse;
}

export const CertificateInspector: React.FC<CertificateInspectorProps> = ({ data }) => {
  const [copiedSAN, setCopiedSAN] = useState(false);

  // Extract certificate from the first audited protocol with a cert
  const certificate: CertificateInfo | undefined = data.crypto_posture?.protocols_audited
    .map((p) => p.tls_handshake?.certificate)
    .find((c): c is CertificateInfo => !!c);

  if (!certificate) {
    return (
      <section className="dashboard-section cert-inspector-section">
        <div className="section-header-bar">
          <div>
            <h2 className="section-heading">X.509 Certificate Chain & Cryptographic Trust</h2>
            <p className="section-description">Digital certificate validity, Issuer CA trust hierarchy, and public key parameters.</p>
          </div>
        </div>
        <div className="empty-cert-box font-mono text-xs text-slate-400 p-6 text-center border border-slate-800 rounded bg-[#0d1424]">
          No active X.509 certificate extracted from current mail exchange endpoints.
        </div>
      </section>
    );
  }

  const daysLeft = certificate.days_until_expiry;
  const isExpired = certificate.is_expired || daysLeft <= 0;
  const isExpiringSoon = !isExpired && daysLeft <= 60;

  const copySANs = async () => {
    if (certificate.san_list.length) {
      await navigator.clipboard.writeText(certificate.san_list.join(', '));
      setCopiedSAN(true);
      setTimeout(() => setCopiedSAN(false), 2000);
    }
  };

  return (
    <section className="dashboard-section cert-inspector-section" aria-label="X.509 Certificate Chain Inspection">
      <div className="section-header-bar">
        <div>
          <h2 className="section-heading">X.509 Certificate Chain & Cryptographic Trust</h2>
          <p className="section-description">
            Digital identity verification, Certificate Authority (CA) root trust, and cryptographic parameters.
          </p>
        </div>

        {/* Expiration Countdown Badge */}
        <div className="cert-status-badge-wrap">
          {isExpired ? (
            <span className="cert-badge expired font-mono text-xs">
              <XCircle size={13} /> CERTIFICATE EXPIRED ({Math.abs(daysLeft)} days ago)
            </span>
          ) : isExpiringSoon ? (
            <span className="cert-badge expiring font-mono text-xs">
              <Clock size={13} /> EXPIRES SOON ({daysLeft} days remaining)
            </span>
          ) : (
            <span className="cert-badge valid font-mono text-xs">
              <CheckCircle2 size={13} /> VALID ({daysLeft} days remaining)
            </span>
          )}
        </div>
      </div>

      <div className="cert-card-deck">
        {/* Certificate Identity Panel */}
        <div className="cert-info-card">
          <div className="cert-card-header">
            <Globe size={16} className="text-cyan-400" />
            <span className="font-semibold text-slate-200">Subject Identity & Common Name</span>
          </div>

          <div className="cert-field-group font-mono text-xs">
            <div className="cert-field-row">
              <span className="field-label">Subject CN:</span>
              <span className="field-val text-cyan-300 font-semibold">{certificate.subject_cn || 'None'}</span>
            </div>
            <div className="cert-field-row">
              <span className="field-label">Subject DN:</span>
              <span className="field-val text-slate-300 truncate" title={certificate.subject_dn}>
                {certificate.subject_dn}
              </span>
            </div>
            <div className="cert-field-row">
              <span className="field-label">Serial Number:</span>
              <span className="field-val text-slate-400">{certificate.serial_number}</span>
            </div>
            <div className="cert-field-row">
              <span className="field-label">Domain Match:</span>
              <span className={`field-val ${certificate.matches_domain !== false ? 'text-emerald-400' : 'text-rose-400'}`}>
                {certificate.matches_domain !== false ? 'Verified (Matches FQDN)' : 'Mismatch Warning'}
              </span>
            </div>
          </div>
        </div>

        {/* Issuer CA & Validity */}
        <div className="cert-info-card">
          <div className="cert-card-header">
            <Layers size={16} className="text-indigo-400" />
            <span className="font-semibold text-slate-200">Issuer Authority & Validity Period</span>
          </div>

          <div className="cert-field-group font-mono text-xs">
            <div className="cert-field-row">
              <span className="field-label">Issuer CA:</span>
              <span className="field-val text-indigo-300 font-semibold">{certificate.issuer_cn || certificate.issuer_dn}</span>
            </div>
            <div className="cert-field-row">
              <span className="field-label">Trust Class:</span>
              <span className={`field-val ${certificate.is_self_signed ? 'text-rose-400' : 'text-emerald-400'}`}>
                {certificate.is_self_signed ? 'Untrusted (Self-Signed)' : 'Public Root CA Trusted'}
              </span>
            </div>
            <div className="cert-field-row">
              <span className="field-label">Valid From:</span>
              <span className="field-val text-slate-300">{certificate.valid_from}</span>
            </div>
            <div className="cert-field-row">
              <span className="field-label">Valid To:</span>
              <span className="field-val text-slate-300">{certificate.valid_to}</span>
            </div>
          </div>
        </div>

        {/* Cryptographic Algorithm Profile */}
        <div className="cert-info-card">
          <div className="cert-card-header">
            <Key size={16} className="text-emerald-400" />
            <span className="font-semibold text-slate-200">Cryptographic Key Primitives</span>
          </div>

          <div className="cert-field-group font-mono text-xs">
            <div className="cert-field-row">
              <span className="field-label">Public Key Algorithm:</span>
              <span className="field-val text-emerald-300">{certificate.public_key_algorithm}</span>
            </div>
            <div className="cert-field-row">
              <span className="field-label">Key Size / Curve:</span>
              <span className="field-val text-slate-200 font-semibold">
                {certificate.key_size_bits ? `${certificate.key_size_bits} bits` : 'Standard Curve'}
              </span>
            </div>
            <div className="cert-field-row">
              <span className="field-label">Signature Digest:</span>
              <span className="field-val text-slate-300">{certificate.signature_algorithm}</span>
            </div>
            <div className="cert-field-row">
              <span className="field-label">NIST SP 800-57:</span>
              <span className="field-val text-emerald-400 font-semibold">
                {certificate.key_size_bits && certificate.key_size_bits < 2048 ? 'Deficient (<2048)' : 'Compliant (>=112-bit security)'}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* SAN List & Warnings */}
      <div className="san-warnings-container">
        <div className="san-list-wrap">
          <div className="flex items-center justify-between mb-2">
            <span className="font-mono text-xs text-slate-400 font-semibold">
              Subject Alternative Names (SAN) ({certificate.san_list.length}):
            </span>
            <button
              onClick={copySANs}
              className="copy-sans-btn font-mono text-xs flex items-center gap-1 text-slate-400 hover:text-slate-200"
            >
              {copiedSAN ? <Check size={12} className="text-emerald-400" /> : <Copy size={12} />}
              <span>{copiedSAN ? 'Copied' : 'Copy All'}</span>
            </button>
          </div>
          <div className="san-chips-flow">
            {certificate.san_list.map((san) => (
              <span key={san} className="san-chip font-mono text-xs">
                {san}
              </span>
            ))}
          </div>
        </div>

        {certificate.warnings && certificate.warnings.length > 0 && (
          <div className="cert-warnings-banner font-mono text-xs">
            <AlertTriangle size={15} className="text-amber-400 shrink-0" />
            <div className="warnings-content">
              <strong className="text-amber-300">Certificate Warnings Detected:</strong>
              <ul className="mt-1 list-disc list-inside text-slate-300">
                {certificate.warnings.map((w, idx) => (
                  <li key={idx}>{w}</li>
                ))}
              </ul>
            </div>
          </div>
        )}
      </div>
    </section>
  );
};
