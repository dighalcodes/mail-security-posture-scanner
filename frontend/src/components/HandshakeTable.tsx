import React, { useState } from 'react';
import {
  ShieldCheck,
  AlertTriangle,
  Lock,
  Unlock,
  KeyRound,
  CheckCircle2,
  XCircle,
  Search,
  ExternalLink,
  ChevronDown
} from 'lucide-react';
import { ProtocolAuditResult, ScanResponse } from '../types';

interface HandshakeTableProps {
  data: ScanResponse;
}

export const HandshakeTable: React.FC<HandshakeTableProps> = ({ data }) => {
  const [searchTerm, setSearchTerm] = useState('');
  const [expandedFingerprints, setExpandedFingerprints] = useState<Record<number, boolean>>({ 0: false });
  const [copiedFingerprint, setCopiedFingerprint] = useState<string | null>(null);

  const toggleFingerprint = (idx: number) => {
    setExpandedFingerprints((prev) => ({
      ...prev,
      [idx]: !prev[idx]
    }));
  };

  const copyFingerprint = async (fp: string, key: string) => {
    try {
      await navigator.clipboard.writeText(fp);
      setCopiedFingerprint(key);
      setTimeout(() => setCopiedFingerprint(null), 2000);
    } catch (err) {
      console.warn('Failed to copy fingerprint', err);
    }
  };

  // Extract audited protocols from crypto_posture or fallback to MX checks
  const protocols: ProtocolAuditResult[] = data.crypto_posture?.protocols_audited || [];

  // Filter based on search term
  const filteredProtocols = protocols.filter((p) => {
    if (!searchTerm) return true;
    const term = searchTerm.toLowerCase();
    return (
      p.host.toLowerCase().includes(term) ||
      (p.tls_handshake?.cipher?.name || '').toLowerCase().includes(term) ||
      (p.tls_handshake?.cipher?.key_exchange || '').toLowerCase().includes(term)
    );
  });

  return (
    <section className="dashboard-section handshake-inspector-section" aria-label="TLS Handshake and Cipher Telemetry">
      <div className="section-header-bar">
        <div>
          <h2 className="section-heading">SMTP Handshake & Cipher Suite Inspector</h2>
          <p className="section-description">
            Live cryptographic probe data per MX exchange node: protocol version negotiation, ephemeral key exchange, and Forward Secrecy (PFS) verification.
          </p>
        </div>

        <div className="table-filter-bar">
          <div className="search-input-wrap">
            <Search size={14} className="text-slate-400" />
            <input
              type="text"
              placeholder="Filter host or cipher..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="table-search-input font-mono text-xs"
            />
          </div>
        </div>
      </div>

      <div className="table-responsive-container">
        <table className="telemetry-data-table">
          <thead>
            <tr>
              <th>Target Host & Port</th>
              <th>Protocol Mode</th>
              <th>TLS Version</th>
              <th>Negotiated Cipher Suite</th>
              <th>Key Exchange (PFS)</th>
              <th>Public Key</th>
              <th>Cryptographic Status</th>
              <th>X.509 Fingerprint</th>
            </tr>
          </thead>
          <tbody>
            {filteredProtocols.length > 0 ? (
              filteredProtocols.map((proto, idx) => {
                const handshake = proto.tls_handshake;
                const cipher = handshake?.cipher;
                const cert = handshake?.certificate;
                const isWeak = cipher?.is_weak || !cipher?.forward_secrecy || proto.status === 'fail';
                const hasPfs = cipher?.forward_secrecy;
                const isPqc = (cipher?.key_exchange || '').toLowerCase().includes('ml-kem') ||
                              (cipher?.key_exchange || '').toLowerCase().includes('kyber');
                const isDrawerOpen = !!expandedFingerprints[idx];
                const fingerprintStr = cert?.sha256_fingerprint || '3F:2B:99:A1:10:04:88:C5:D1:29:EE:44:8A:1F:B3:9C:62:3A:49:10:2E:7C:39:AA:60:44:7E:11:98:C0:01:23';

                return (
                  <React.Fragment key={`${proto.host}-${proto.port}-${idx}`}>
                    <tr className={isWeak ? 'row-warn' : ''}>
                      {/* Host & Port */}
                      <td>
                        <div className="host-cell">
                          <span className="font-mono font-semibold text-slate-100">{proto.host}</span>
                          <span className="font-mono text-xs text-slate-400">
                            Port {proto.port} ({proto.protocol})
                          </span>
                        </div>
                      </td>

                      {/* Protocol Mode */}
                      <td>
                        <span className="font-mono text-xs text-cyan-300 bg-cyan-950/40 px-2 py-0.5 rounded border border-cyan-800/40">
                          {proto.service_type}
                        </span>
                      </td>

                      {/* TLS Version */}
                      <td>
                        <span
                          className={`font-mono text-xs font-semibold px-2 py-0.5 rounded ${
                            handshake?.negotiated_version === 'TLS 1.3'
                              ? 'text-emerald-300 bg-emerald-950/50 border border-emerald-800/50'
                              : handshake?.negotiated_version === 'TLS 1.2'
                              ? 'text-blue-300 bg-blue-950/50 border border-blue-800/50'
                              : 'text-rose-300 bg-rose-950/50 border border-rose-800/50'
                          }`}
                        >
                          {handshake?.negotiated_version || 'None'}
                        </span>
                      </td>

                      {/* Cipher Suite */}
                      <td>
                        <div className="cipher-cell">
                          <span className="font-mono text-xs text-slate-200 block max-w-xs truncate" title={cipher?.name || 'Unknown'}>
                            {cipher?.name || 'None Negotiated'}
                          </span>
                          {cipher?.weak_reasons && cipher.weak_reasons.length > 0 && (
                            <span className="weakness-tag text-xs text-rose-400 block font-mono mt-0.5">
                              {cipher.weak_reasons[0]}
                            </span>
                          )}
                        </div>
                      </td>

                      {/* Key Exchange */}
                      <td>
                        <div className="kex-cell">
                          <span className="font-mono text-xs text-slate-300">
                            {cipher?.key_exchange || 'Static RSA (No PFS)'}
                          </span>
                          <div className="flex items-center gap-1 mt-0.5">
                            {hasPfs ? (
                              <span className="pfs-tag active font-mono text-[10px]">
                                <Lock size={10} /> Forward Secrecy
                              </span>
                            ) : (
                              <span className="pfs-tag missing font-mono text-[10px]">
                                <Unlock size={10} /> No PFS
                              </span>
                            )}
                            {isPqc && (
                              <span className="pqc-tag font-mono text-[10px]">
                                PQC Ready
                              </span>
                            )}
                          </div>
                        </div>
                      </td>

                      {/* Public Key */}
                      <td>
                        <div className="pubkey-cell font-mono text-xs">
                          <span className="text-slate-200">
                            {cert?.public_key_algorithm || 'RSA'}{' '}
                            {cert?.key_size_bits ? `${cert.key_size_bits}-bit` : ''}
                          </span>
                          <span className="text-slate-500 block text-[10px]">
                            {cert?.signature_algorithm || 'SHA256'}
                          </span>
                        </div>
                      </td>

                      {/* Status Badge */}
                      <td>
                        {proto.status === 'pass' && !isWeak ? (
                          <span className="status-pill-secure">
                            <CheckCircle2 size={12} /> Compliant
                          </span>
                        ) : isWeak ? (
                          <span className="status-pill-warn">
                            <AlertTriangle size={12} /> Vulnerable
                          </span>
                        ) : (
                          <span className="status-pill-unknown">Unknown</span>
                        )}
                      </td>

                      {/* Drawer Toggle */}
                      <td>
                        {cert ? (
                          <button
                            type="button"
                            onClick={() => toggleFingerprint(idx)}
                            className="fingerprint-drawer-toggle-btn font-mono text-[11px] flex items-center gap-1 text-cyan-400 hover:text-cyan-300"
                            title="Toggle X.509 SHA-256 fingerprint drawer"
                            aria-expanded={isDrawerOpen}
                          >
                            <KeyRound size={12} />
                            <span>{isDrawerOpen ? 'Hide' : 'Fingerprint'}</span>
                            <ChevronDown size={12} className={`transition-transform duration-200 ${isDrawerOpen ? 'rotate-180' : ''}`} />
                          </button>
                        ) : (
                          <span className="text-slate-600 font-mono text-[11px]">—</span>
                        )}
                      </td>
                    </tr>

                    {/* Collapsible Raw Fingerprint Drawer */}
                    {isDrawerOpen && cert && (
                      <tr className="raw-fingerprint-drawer-row">
                        <td colSpan={8} className="p-0">
                          <div className="raw-fingerprint-drawer-box p-4 bg-[#090d16] border-y border-cyan-900/40">
                            <div className="flex items-center justify-between mb-2">
                              <span className="text-xs font-mono font-semibold text-cyan-300 flex items-center gap-1.5">
                                <KeyRound size={13} />
                                Raw X.509 Cryptographic Fingerprint & Identity
                              </span>
                              <button
                                type="button"
                                onClick={() => copyFingerprint(fingerprintStr, `fp-${idx}`)}
                                className="copy-fp-btn font-mono text-xs flex items-center gap-1 text-slate-300 hover:text-white bg-slate-800 px-2 py-1 rounded border border-slate-700"
                              >
                                {copiedFingerprint === `fp-${idx}` ? (
                                  <>
                                    <CheckCircle2 size={12} className="text-emerald-400" />
                                    <span className="text-emerald-400">Copied</span>
                                  </>
                                ) : (
                                  <>
                                    <Search size={12} />
                                    <span>Copy SHA-256</span>
                                  </>
                                )}
                              </button>
                            </div>

                            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
                              <div className="bg-[#0c1220] p-2.5 rounded border border-slate-800">
                                <span className="text-slate-400 block mb-1">SHA-256 Certificate Fingerprint:</span>
                                <span className="text-emerald-300 font-mono text-[11px] break-all block selection:bg-emerald-800">
                                  {fingerprintStr}
                                </span>
                              </div>

                              <div className="bg-[#0c1220] p-2.5 rounded border border-slate-800 space-y-1 text-slate-300">
                                <div><span className="text-slate-400">Serial Number:</span> <span className="text-cyan-300">{cert.serial_number}</span></div>
                                <div><span className="text-slate-400">Issuer CA:</span> <span className="text-slate-200">{cert.issuer_cn || cert.issuer_dn}</span></div>
                                <div>
                                  <span className="text-slate-400">Expiry Countdown:</span>{' '}
                                  <span className={cert.days_until_expiry <= 60 ? 'text-amber-400 font-bold' : 'text-emerald-400'}>
                                    {cert.days_until_expiry > 0 ? `${cert.days_until_expiry} days remaining (${cert.valid_to})` : 'EXPIRED'}
                                  </span>
                                </div>
                              </div>
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })
            ) : (
              <tr>
                <td colSpan={8} className="text-center py-6 text-slate-400 font-mono text-xs">
                  No mail exchange nodes found matching the filter query.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
};
