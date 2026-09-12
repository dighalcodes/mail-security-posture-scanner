import React, { useState } from 'react';
import {
  CheckCircle2,
  AlertTriangle,
  XCircle,
  HelpCircle,
  ChevronDown,
  ChevronUp,
  Copy,
  Check,
  Shield,
  FileCode,
  ExternalLink
} from 'lucide-react';
import { CheckResult, CheckStatus, ScanResponse } from '../types';

interface ProtocolMatrixProps {
  data: ScanResponse;
}

export const ProtocolMatrix: React.FC<ProtocolMatrixProps> = ({ data }) => {
  const [expandedCards, setExpandedCards] = useState<Record<string, boolean>>({
    'SPF': false,
    'DKIM': false,
    'DMARC': true, // DMARC open by default to show policy
    'MTA-STS': false,
    'TLS-RPT': false,
    'DANE/TLSA': false
  });

  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const toggleExpand = (name: string) => {
    setExpandedCards((prev) => ({
      ...prev,
      [name]: !prev[name]
    }));
  };

  const copyToClipboard = async (text: string, key: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 2000);
    } catch (err) {
      console.warn('Clipboard write error', err);
    }
  };

  const getStatusBadge = (status: CheckStatus) => {
    switch (status) {
      case 'pass':
        return (
          <span className="status-badge-chip secure">
            <CheckCircle2 size={12} /> Secure
          </span>
        );
      case 'warn':
        return (
          <span className="status-badge-chip warning">
            <AlertTriangle size={12} /> Warning
          </span>
        );
      case 'fail':
        return (
          <span className="status-badge-chip critical">
            <XCircle size={12} /> Deficient
          </span>
        );
      default:
        return (
          <span className="status-badge-chip unknown">
            <HelpCircle size={12} /> Unknown
          </span>
        );
    }
  };

  const checks = data.checks || [];

  return (
    <section className="dashboard-section protocol-matrix-section" aria-label="Email Authentication & Security Matrix">
      <div className="section-header-bar">
        <div>
          <h2 className="section-heading">Email Authentication & DNS Authority Matrix</h2>
          <p className="section-description">
            Cryptographic identity verification, sender authorization, and policy enforcement across DNS and transport layers.
          </p>
        </div>
        <span className="badge-count-pill font-mono">{checks.length} Controls Audited</span>
      </div>

      <div className="protocol-cards-grid">
        {checks.map((check) => {
          const isExpanded = !!expandedCards[check.name];
          const details = check.details || {};
          const recordHost = details.record_host || '@';
          const recordValue = details.record_value || details.message || 'No record published';
          const rfc = getRfcStandard(check.name);

          return (
            <div
              key={check.name}
              className={`protocol-control-card ${check.status} ${isExpanded ? 'card-expanded' : ''}`}
            >
              {/* Card Header */}
              <div className="protocol-card-head">
                <div className="protocol-title-group">
                  <span className="protocol-shortname font-mono">{check.name}</span>
                  <span className="protocol-rfc font-mono text-xs text-slate-500">{rfc}</span>
                </div>
                {getStatusBadge(check.status)}
              </div>

              {/* Card Body - Key Takeaways */}
              <div className="protocol-card-summary">
                <p className="summary-message text-sm text-slate-300">
                  {details.message || check.recommendation || 'Evaluated against security standard.'}
                </p>

                {/* Key Parsed Attributes */}
                <div className="protocol-attributes-chips">
                  {Object.entries(details)
                    .filter(([k]) => !['record_value', 'message', 'record_type', 'error'].includes(k))
                    .slice(0, 3)
                    .map(([key, val]) => (
                      <div key={key} className="attribute-chip font-mono text-xs">
                        <span className="attr-key">{key}:</span>
                        <span className="attr-val">{String(val)}</span>
                      </div>
                    ))}
                </div>
              </div>

              {/* Expand / Collapse Control */}
              <div className="protocol-card-actions">
                <button
                  type="button"
                  onClick={() => toggleExpand(check.name)}
                  className="toggle-expand-btn"
                  aria-expanded={isExpanded}
                >
                  <FileCode size={13} />
                  <span>{isExpanded ? 'Collapse Raw Record' : 'Inspect Raw DNS Record'}</span>
                  <ChevronDown size={14} className={`transition-transform duration-200 ${isExpanded ? 'rotate-180' : ''}`} />
                </button>
              </div>

              {/* Expanded Raw DNS / Policy Drawer with Smooth Height Transition */}
              <div className={`protocol-expanded-content-wrapper transition-all duration-300 ease-in-out overflow-hidden ${isExpanded ? 'max-h-96 opacity-100 mt-2.5' : 'max-h-0 opacity-0 mt-0 pointer-events-none'}`}>
                <div className="protocol-expanded-content">
                  <div className="raw-record-meta font-mono text-xs">
                    <span className="text-slate-400">Host:</span>
                    <span className="text-cyan-300 font-semibold">{recordHost}</span>
                  </div>

                  <div className="raw-code-box">
                    <pre className="raw-record-text font-mono text-xs">{recordValue}</pre>
                    <button
                      type="button"
                      onClick={() => copyToClipboard(recordValue, check.name)}
                      className="raw-copy-btn"
                      title="Copy raw record"
                    >
                      {copiedKey === check.name ? (
                        <>
                          <Check size={12} className="text-emerald-400" />
                          <span className="text-emerald-400">Copied</span>
                        </>
                      ) : (
                        <>
                          <Copy size={12} />
                          <span>Copy</span>
                        </>
                      )}
                    </button>
                  </div>

                  {check.recommendation && (
                    <div className="protocol-recommendation-note font-mono text-xs">
                      <strong className="text-amber-400">Advisory: </strong>
                      <span className="text-slate-300">{check.recommendation}</span>
                    </div>
                  )}
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
};

function getRfcStandard(name: string): string {
  switch (name) {
    case 'SPF':
      return 'RFC 7208';
    case 'DKIM':
      return 'RFC 6376';
    case 'DMARC':
      return 'RFC 7489';
    case 'MTA-STS':
      return 'RFC 8461';
    case 'TLS-RPT':
      return 'RFC 8460';
    case 'DANE/TLSA':
      return 'RFC 6698 / 7672';
    default:
      return 'RFC STD';
  }
}
