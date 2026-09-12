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

                return (
                  <tr key={`${proto.host}-${proto.port}-${idx}`} className={isWeak ? 'row-warn' : ''}>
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
                  </tr>
                );
              })
            ) : (
              <tr>
                <td colSpan={7} className="text-center py-6 text-slate-400 font-mono text-xs">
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
