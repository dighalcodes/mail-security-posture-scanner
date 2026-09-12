export type CheckStatus = 'pass' | 'warn' | 'fail' | 'unknown';

export interface CheckResult {
  name: string;
  status: CheckStatus;
  details: Record<string, string | number | boolean | string[] | Record<string, unknown>>;
  recommendation?: string;
}

export interface ScanResponse {
  domain: string;
  score: number;
  checks: CheckResult[];
  scanned_at: string;
}

export const mockScanResponse: ScanResponse = {
  domain: 'target.gov.in',
  score: 87,
  scanned_at: '2026-09-12T14:36:12Z',
  checks: [
    {
      name: 'SPF',
      status: 'pass',
      details: {
        'record_type': 'TXT',
        'record_host': '@',
        'record_value': 'v=spf1 include:_spf.gov.in ip4:203.0.113.12 -all',
        'lookups': 2,
        'policy': 'strict',
        'message': 'SPF record is present and policy is restrictive.'
      },
      recommendation: 'Maintain SPF include path discipline and keep DNS lookups below RFC 7208 limits.'
    },
    {
      name: 'DKIM',
      status: 'warn',
      details: {
        'selector': 'mail',
        'record_host': 'mail._domainkey.target.gov.in',
        'record_value': 'v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA',
        'status': 'legacy selector',
        'message': 'DKIM key published but selector rotation is overdue.'
      },
      recommendation: 'Rotate the DKIM selector key and enforce signing across all outbound relays.'
    },
    {
      name: 'DMARC',
      status: 'pass',
      details: {
        'record_host': '_dmarc.target.gov.in',
        'record_value': 'v=DMARC1; p=reject; rua=mailto:dmarc@target.gov.in; ruf=mailto:forensics@target.gov.in; adkim=s; aspf=s; pct=100',
        'policy': 'reject',
        'enforcement': 'full',
        'message': 'DMARC record is enforcing and includes aggregate/forensic reporting.'
      },
      recommendation: 'Continue to monitor DMARC forensic and aggregate reports for policy drift.'
    },
    {
      name: 'MX & STARTTLS',
      status: 'warn',
      details: {
        'mx_records': ['mx1.target.gov.in', 'mx2.target.gov.in'],
        'starttls_status': 'partial',
        'tls_version': 'TLS 1.2',
        'mx_host': 'mx1.target.gov.in',
        'certificate_valid': true,
        'cipher_suite': 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256',
        'certificate_expiry': '2027-12-31',
        'message': 'MX records are present, but STARTTLS posture varies across exchange nodes.'
      },
      recommendation: 'Enforce TLS 1.2+ requiring ECDHE and forward secrecy suites across mail gateways.'
    },
    {
      name: 'MTA-STS',
      status: 'pass',
      details: {
        'record_host': '_mta-sts.target.gov.in',
        'record_value': 'v=STSv1; id=20260912T143612Z; mode=enforce; mx=mx1.target.gov.in; mx=mx2.target.gov.in; max_age=86400',
        'enforced': true,
        'message': 'MTA-STS policy is published in enforce mode.'
      },
      recommendation: 'Keep MTA-STS policy history aligned with certificate rotation cycles.'
    },
    {
      name: 'TLS-RPT',
      status: 'warn',
      details: {
        'record_host': '_smtp._tls.target.gov.in',
        'record_value': 'v=TLSRPTv1; rua=mailto:tlsrpt@target.gov.in; retry=policy; max_age=86400',
        'message': 'TLS-RPT record exists but report delivery address lacks an external downstream contact.'
      },
      recommendation: 'Add a staffed reporting mailbox and ensure repeated failures produce structured TLS-RPT payloads.'
    },
    {
      name: 'DANE/TLSA',
      status: 'fail',
      details: {
        'record_host': '_25._tcp.mx1.target.gov.in',
        'record_value': '3 1 1 8F4B...F018',
        'dnssec': 'disabled',
        'message': 'TLSA/DANE record is missing on MX node. DNSSEC chain not currently distributed.'
      },
      recommendation: 'Publish TLSA records for MX hosts and enable DNSSEC validation on the mail zone.'
    }
  ]
};
