import React, { useState } from 'react';
import {
  AlertTriangle,
  ShieldAlert,
  Terminal,
  Copy,
  Check,
  Code2,
  FileText,
  SlidersHorizontal,
  ChevronRight,
  Zap,
  Sparkles
} from 'lucide-react';
import { AiDetailLevel, FindingSeverity, ScanResponse, SecurityFinding } from '../types';

interface RemediationEngineProps {
  data: ScanResponse;
  selectedSeverity: FindingSeverity | 'ALL';
  setSelectedSeverity: (sev: FindingSeverity | 'ALL') => void;
  aiDetail?: AiDetailLevel;
}

type ConfigTarget = 'DNS' | 'POSTFIX' | 'EXIM' | 'SENDMAIL' | 'SCRIPT';

export const RemediationEngine: React.FC<RemediationEngineProps> = ({
  data,
  selectedSeverity,
  setSelectedSeverity,
  aiDetail = 'verbose'
}) => {
  const [activeConfigTab, setActiveConfigTab] = useState<Record<string, ConfigTarget>>({});
  const [copiedSnippetId, setCopiedSnippetId] = useState<string | null>(null);

  const findings: SecurityFinding[] = data.prioritized_findings || [];

  // Filter findings by severity
  const filteredFindings = findings.filter((f) => {
    if (selectedSeverity === 'ALL') return true;
    return f.severity === selectedSeverity;
  });

  const getTargetTab = (findingTitle: string): ConfigTarget => {
    return activeConfigTab[findingTitle] || 'DNS';
  };

  const setTargetTab = (findingTitle: string, tab: ConfigTarget) => {
    setActiveConfigTab((prev) => ({
      ...prev,
      [findingTitle]: tab
    }));
  };

  const copySnippet = async (text: string, id: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedSnippetId(id);
      setTimeout(() => setCopiedSnippetId(null), 2200);
    } catch (err) {
      console.warn('Failed to copy snippet', err);
    }
  };

  // Generate tailored configuration snippets based on domain and finding
  const generateSnippets = (finding: SecurityFinding, domain: string) => {
    const isDmarc = finding.title.toLowerCase().includes('dmarc');
    const isSpf = finding.title.toLowerCase().includes('spf');
    const isDane = finding.title.toLowerCase().includes('tlsa') || finding.title.toLowerCase().includes('dane');
    const isTls = finding.title.toLowerCase().includes('tls') || finding.title.toLowerCase().includes('cipher') || finding.title.toLowerCase().includes('sweet32');
    const isCert = finding.title.toLowerCase().includes('cert');

    return {
      DNS: isDmarc
        ? `; DMARC Strict Enforce Record for ${domain}\n_dmarc.${domain}.  3600  IN  TXT  "v=DMARC1; p=reject; sp=reject; pct=100; rua=mailto:dmarc-reports@${domain}; ruf=mailto:forensics@${domain}; aspf=s; adkim=s"`
        : isSpf
        ? `; Hardened SPF Record for ${domain} (RFC 7208)\n${domain}.  3600  IN  TXT  "v=spf1 mx ip4:164.100.0.0/16 -all"`
        : isDane
        ? `; DANE TLSA Record for MX port 25 (RFC 6698)\n_25._tcp.mail.${domain}.  3600  IN  TLSA  3 1 1 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
        : isCert
        ? `; ACME DNS-01 Challenge Record for TLS Cert Renewal\n_acme-challenge.mail.${domain}.  300  IN  TXT  "h8xL0qJ9...auth_token"`
        : `; MTA-STS Discovery Record\n_mta-sts.${domain}.  3600  IN  TXT  "v=STSv1; id=20260912T000000Z;"`,

      POSTFIX: isTls
        ? `# /etc/postfix/main.cf - Defense Posture Hardening\nsmtpd_tls_security_level = may\nsmtpd_tls_mandatory_protocols = !SSLv2,!SSLv3,!TLSv1,!TLSv1.1\nsmtpd_tls_protocols = !SSLv2,!SSLv3,!TLSv1,!TLSv1.1\nsmtpd_tls_mandatory_ciphers = high\ntls_high_cipherlist = ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384\nsmtp_tls_security_level = dane\nsmtp_dns_support_level = dnssec`
        : isDmarc || isSpf
        ? `# /etc/postfix/main.cf - Ingress Authentication Validation\nsmtpd_milters = inet:localhost:8891, inet:localhost:8893\nnon_smtpd_milters = inet:localhost:8891, inet:localhost:8893\nmilter_default_action = accept`
        : `# /etc/postfix/main.cf - Modern TLS & MTA-STS\nsmtp_tls_policy_maps = socketmap:inet:127.0.0.1:8461:postfix\nsmtpd_tls_cert_file = /etc/ssl/certs/mail_${domain}.crt\nsmtpd_tls_key_file = /etc/ssl/private/mail_${domain}.key`,

      EXIM: isTls
        ? `# /etc/exim4/exim4.conf - Hardened TLS and Ciphers\ntls_advertise_hosts = *\ntls_require_ciphers = ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384\ntls_certificate = /etc/ssl/mail.crt\ntls_privatekey = /etc/ssl/mail.key\ntls_verify_certificates = /etc/ssl/certs/ca-certificates.crt`
        : `# /etc/exim4/exim4.conf - Authentication\ndkim_domain = ${domain}\ndkim_selector = def2026\ndkim_private_key = /etc/exim4/dkim.key`,

      SENDMAIL: isTls
        ? `dnl # sendmail.mc - Disallow weak ciphers and enforce TLS 1.2+\nLOCAL_CONFIG\nO CipherList=HIGH:!aNULL:!MD5:!3DES:!RC4\nO ServerSSLOptions=+SSL_OP_NO_SSLv2 +SSL_OP_NO_SSLv3 +SSL_OP_NO_TLSv1 +SSL_OP_NO_TLSv1_1\nO ClientSSLOptions=+SSL_OP_NO_SSLv2 +SSL_OP_NO_SSLv3 +SSL_OP_NO_TLSv1 +SSL_OP_NO_TLSv1_1`
        : `dnl # sendmail.mc - Authentication Milters\nINPUT_MAIL_FILTER(\`opendkim', \`S=inet:8891@localhost')\nINPUT_MAIL_FILTER(\`opendmarc', \`S=inet:8893@localhost')`,

      SCRIPT: `#!/usr/bin/env bash
# AegisCrypta Automated Remediation Playbook (fix_postfix.sh)
# Target Domain: ${domain}
set -euo pipefail

echo "[AegisCrypta] Deploying NIST SP 800-52r2 cryptographic policies..."
postconf -e "smtpd_tls_security_level = encrypt"
postconf -e "smtp_tls_security_level = dane"
postconf -e "smtpd_tls_mandatory_protocols = >=TLSv1.2"
postconf -e "smtpd_tls_protocols = !SSLv2, !SSLv3, !TLSv1, !TLSv1.1"
postconf -e "tls_preempt_cipherlist = yes"

echo "[AegisCrypta] Reloading MTA services..."
systemctl reload postfix
echo "[AegisCrypta] Postfix successfully hardened."`
    };
  };

  const getSeverityBadgeClass = (sev: FindingSeverity) => {
    switch (sev) {
      case 'CRITICAL':
        return 'sev-critical';
      case 'HIGH':
        return 'sev-high';
      case 'MEDIUM':
        return 'sev-medium';
      case 'LOW':
        return 'sev-low';
      default:
        return 'sev-info';
    }
  };

  return (
    <section className="dashboard-section remediation-engine-section" aria-label="AI Remediation and Configuration Engine">
      <div className="section-header-bar">
        <div>
          <div className="flex items-center gap-2">
            <h2 className="section-heading">Interactive AI Remediation & Configuration Engine</h2>
            <span className="ai-engine-tag font-mono text-[11px] flex items-center gap-1">
              <Sparkles size={11} /> AI Risk Synthesizer
            </span>
          </div>
          <p className="section-description">
            Directly actionable mitigations, policy templates, and daemon configuration snippets (DNS, Postfix, Exim, Sendmail) to eliminate posture drift.
          </p>
        </div>

        {/* Severity Filter Tabs */}
        <div className="severity-filter-deck" role="tablist" aria-label="Filter findings by severity">
          {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((sev) => {
            const count = sev === 'ALL' ? findings.length : findings.filter((f) => f.severity === sev).length;
            return (
              <button
                key={sev}
                role="tab"
                aria-selected={selectedSeverity === sev}
                onClick={() => setSelectedSeverity(sev)}
                className={`severity-tab-btn ${selectedSeverity === sev ? 'active' : ''} ${sev.toLowerCase()}`}
              >
                <span>{sev}</span>
                <span className="filter-count-badge font-mono">{count}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Remediation Cards List */}
      <div className="remediation-cards-stack">
        {filteredFindings.length > 0 ? (
          filteredFindings.map((finding, idx) => {
            const currentTab = getTargetTab(finding.title);
            const snippets = generateSnippets(finding, data.domain);
            const activeCode = snippets[currentTab];
            const snippetKey = `${finding.title}-${currentTab}-${idx}`;

            return (
              <article key={idx} className={`remediation-finding-card ${finding.severity.toLowerCase()}`}>
                <div className="finding-card-topbar">
                  <div className="finding-title-group">
                    <span className={`severity-flag-badge ${getSeverityBadgeClass(finding.severity)}`}>
                      {finding.severity}
                    </span>
                    <span className="category-flag-badge font-mono text-xs text-slate-400">
                      {finding.category}
                    </span>
                    <h3 className="finding-title-text">{finding.title}</h3>
                  </div>
                </div>

                <div className="finding-body-text text-sm text-slate-300">
                  {aiDetail === 'executive' ? (
                    <div className="executive-summary-box p-2.5 rounded bg-cyan-950/20 border border-cyan-800/30 text-xs">
                      <div className="flex items-center gap-1.5 text-cyan-400 font-semibold mb-1">
                        <Sparkles size={12} />
                        <span>Executive Takeaway</span>
                      </div>
                      <p className="text-slate-200">{finding.recommendation || finding.description}</p>
                    </div>
                  ) : (
                    <>
                      <p>{finding.description}</p>
                      {finding.recommendation && (
                        <div className="finding-remediation-advice mt-2 font-mono text-xs">
                          <strong className="text-cyan-400">Remediation Blueprint: </strong>
                          <span className="text-slate-200">{finding.recommendation}</span>
                        </div>
                      )}
                    </>
                  )}
                </div>

                {/* Configuration Generator Preview Tabs */}
                <div className="config-generator-container">
                  <div className="config-tabs-nav">
                    <div className="tabs-list">
                      {(['DNS', 'POSTFIX', 'EXIM', 'SENDMAIL', 'SCRIPT'] as const).map((tab) => (
                        <button
                          key={tab}
                          type="button"
                          onClick={() => setTargetTab(finding.title, tab)}
                          className={`config-target-tab ${currentTab === tab ? 'active' : ''}`}
                        >
                          <Code2 size={12} />
                          <span>
                            {tab === 'DNS'
                              ? 'DNS Record'
                              : tab === 'POSTFIX'
                              ? 'Postfix main.cf'
                              : tab === 'SCRIPT'
                              ? 'fix_postfix.sh'
                              : tab}
                          </span>
                        </button>
                      ))}
                    </div>

                    <button
                      type="button"
                      onClick={() => copySnippet(activeCode, snippetKey)}
                      className="copy-snippet-action-btn"
                      title="Copy Configuration Snippet to Clipboard"
                    >
                      {copiedSnippetId === snippetKey ? (
                        <>
                          <Check size={13} className="text-emerald-400" />
                          <span className="text-emerald-400 font-mono text-xs font-semibold">Copied to Clipboard</span>
                        </>
                      ) : (
                        <>
                          <Copy size={13} />
                          <span className="font-mono text-xs">Copy Snippet</span>
                        </>
                      )}
                    </button>
                  </div>

                  <div className="config-snippet-viewport">
                    <pre className="config-code-block font-mono text-xs text-slate-200">
                      {activeCode}
                    </pre>
                  </div>
                </div>
              </article>
            );
          })
        ) : (
          <div className="no-findings-box font-mono text-xs text-slate-400 p-8 text-center border border-slate-800 rounded bg-[#0d1424]">
            <Check size={24} className="mx-auto mb-2 text-emerald-400" />
            <p className="text-slate-200 font-semibold text-sm">No security findings in this category</p>
            <p className="mt-1 text-slate-500">
              The target domain fulfills cryptographic requirements for this filter view.
            </p>
          </div>
        )}
      </div>
    </section>
  );
};
