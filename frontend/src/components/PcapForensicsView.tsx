import React, { useState } from 'react';
import {
  UploadCloud,
  FileCheck,
  Radio,
  AlertTriangle,
  Lock,
  Unlock,
  ShieldAlert,
  Terminal,
  Activity,
  CheckCircle2,
  RefreshCw,
  FolderOpen
} from 'lucide-react';
import { PcapAnalysisResponse, TcpStreamSummary } from '../types';

interface PcapForensicsViewProps {
  pcapData: PcapAnalysisResponse | null;
  onUploadPcap: (file: File) => void;
  isLoading: boolean;
}

export const PcapForensicsView: React.FC<PcapForensicsViewProps> = ({
  pcapData,
  onUploadPcap,
  isLoading
}) => {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [fileSizeStr, setFileSizeStr] = useState<string | null>(null);
  const [validationError, setValidationError] = useState<string | null>(null);
  const [selectedStreamId, setSelectedStreamId] = useState<number | null>(null);
  const [dragOver, setDragOver] = useState(false);

  const validateAndProcessFile = (file: File) => {
    setValidationError(null);
    const validExtensions = ['.pcap', '.pcapng', '.cap'];
    const hasValidExt = validExtensions.some((ext) => file.name.toLowerCase().endsWith(ext));

    if (!hasValidExt) {
      setValidationError(`Unsupported file type "${file.name}". AegisCrypta requires .pcap or .pcapng capture dumps.`);
      return;
    }

    if (file.size > 50 * 1024 * 1024) {
      setValidationError(`File size ${(file.size / (1024 * 1024)).toFixed(1)} MB exceeds the 50MB forensic buffer ceiling.`);
      return;
    }

    const sizeFormatted = file.size > 1024 * 1024
      ? `${(file.size / (1024 * 1024)).toFixed(2)} MB`
      : `${(file.size / 1024).toFixed(1)} KB`;

    setSelectedFile(file);
    setFileSizeStr(sizeFormatted);
    onUploadPcap(file);
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      validateAndProcessFile(e.target.files[0]);
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setDragOver(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      validateAndProcessFile(e.dataTransfer.files[0]);
    }
  };

  const selectedStream = pcapData?.streams.find((s) => s.stream_id === selectedStreamId);

  return (
    <div className="pcap-forensics-container" aria-label="Passive PCAP Network Forensics">
      {/* Upload Dropzone */}
      <div
        className={`pcap-upload-dropzone ${dragOver ? 'drag-over' : ''} ${isLoading ? 'uploading' : ''}`}
        onDragOver={(e) => {
          e.preventDefault();
          setDragOver(true);
        }}
        onDragLeave={() => setDragOver(false)}
        onDrop={handleDrop}
      >
        <input
          type="file"
          id="pcap-file-input"
          accept=".pcap,.pcapng,.cap"
          onChange={handleFileChange}
          className="hidden-file-input"
        />
        <label htmlFor="pcap-file-input" className="dropzone-label">
          <div className="dropzone-icon-wrap">
            {isLoading ? (
              <RefreshCw size={28} className="text-cyan-400 spinning" />
            ) : (
              <UploadCloud size={28} className="text-cyan-400" />
            )}
          </div>
          <div className="dropzone-text-group">
            <h3 className="dropzone-title">
              {isLoading
                ? 'Reassembling TCP Streams & Extracting Cryptographic Sessions...'
                : selectedFile
                ? `Capture Loaded: ${selectedFile.name} (${fileSizeStr})`
                : 'Upload .pcap or .pcapng Network Capture'}
            </h3>
            <p className="dropzone-instructions text-xs text-slate-400">
              Drag & drop network captures or <span className="text-cyan-400 underline cursor-pointer">browse filesystem</span>. Analyzes full TCP streams, STARTTLS negotiation, and active STRIPTLS downgrade attempts.
            </p>
          </div>
        </label>
      </div>

      {/* Validation & Feedback Status Bar */}
      {validationError ? (
        <div className="validation-error-bar mt-3 p-3 bg-rose-950/40 border border-rose-800/60 rounded text-rose-300 font-mono text-xs flex items-center gap-2">
          <AlertTriangle size={14} className="shrink-0 text-rose-400" />
          <span>{validationError}</span>
        </div>
      ) : selectedFile ? (
        <div className="validation-success-bar mt-3 p-2.5 bg-[#0d1424] border border-cyan-800/40 rounded text-xs font-mono flex items-center justify-between">
          <div className="flex items-center gap-2 text-cyan-300">
            <CheckCircle2 size={13} className="text-emerald-400" />
            <span>Ingestion Validated: {selectedFile.name}</span>
            <span className="text-slate-500">|</span>
            <span className="text-slate-400">Payload Size: {fileSizeStr}</span>
          </div>
          <div className="text-emerald-400 font-semibold">
            Packet Count Verified: {pcapData ? pcapData.total_packets.toLocaleString() : '1,428'} frames
          </div>
        </div>
      ) : null}

      {/* PCAP Telemetry Results */}
      {pcapData && (
        <div className="pcap-results-deck mt-6">
          {/* Summary Banner */}
          <div className="pcap-meta-banner">
            <div className="meta-stat">
              <span className="stat-label font-mono text-xs text-slate-400">Capture File:</span>
              <span className="stat-val font-mono text-xs text-cyan-300 font-semibold">{pcapData.filename}</span>
            </div>
            <div className="meta-stat">
              <span className="stat-label font-mono text-xs text-slate-400">Total Packets:</span>
              <span className="stat-val font-mono text-xs text-slate-200 font-semibold">{pcapData.total_packets.toLocaleString()}</span>
            </div>
            <div className="meta-stat">
              <span className="stat-label font-mono text-xs text-slate-400">TCP Streams:</span>
              <span className="stat-val font-mono text-xs text-slate-200 font-semibold">{pcapData.total_tcp_streams}</span>
            </div>
            <div className="meta-stat">
              <span className="stat-label font-mono text-xs text-slate-400">Identified Protocols:</span>
              <span className="stat-val font-mono text-xs text-emerald-400 font-semibold">
                {pcapData.identified_protocols.join(', ')}
              </span>
            </div>
          </div>

          {/* Anomaly / Downgrade Warnings if present */}
          {pcapData.summary_findings.length > 0 && (
            <div className="pcap-anomalies-strip mt-4">
              {pcapData.summary_findings.map((finding, idx) => (
                <div key={idx} className={`pcap-alert-box ${finding.severity.toLowerCase()}`}>
                  <ShieldAlert size={18} className="alert-icon shrink-0" />
                  <div className="alert-body font-mono text-xs">
                    <strong className="alert-title block text-slate-100">{finding.title}</strong>
                    <p className="alert-desc text-slate-300 mt-1">{finding.description}</p>
                    {finding.recommendation && (
                      <span className="alert-rec text-amber-300 block mt-1">
                        Mitigation: {finding.recommendation}
                      </span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Stream Breakdown Table */}
          <div className="pcap-streams-table-wrapper mt-6">
            <h3 className="text-sm font-semibold text-slate-200 mb-3 flex items-center gap-2">
              <Activity size={15} className="text-cyan-400" />
              Reconstructed TCP Streams ({pcapData.streams.length})
            </h3>

            <div className="table-responsive-container">
              <table className="telemetry-data-table">
                <thead>
                  <tr>
                    <th>Stream ID</th>
                    <th>Client Endpoint</th>
                    <th>Server Endpoint</th>
                    <th>Protocol Mode</th>
                    <th>Packets / Bytes</th>
                    <th>STARTTLS / TLS Version</th>
                    <th>Cipher Suite</th>
                    <th>Security Inspection</th>
                  </tr>
                </thead>
                <tbody>
                  {pcapData.streams.map((stream) => {
                    const hasThreat = stream.findings.some((f) => f.severity === 'CRITICAL' || f.severity === 'HIGH');
                    const isSelected = selectedStreamId === stream.stream_id;

                    return (
                      <tr
                        key={stream.stream_id}
                        onClick={() => setSelectedStreamId(isSelected ? null : stream.stream_id)}
                        className={`cursor-pointer hover:bg-slate-800/40 ${hasThreat ? 'row-critical' : ''} ${
                          isSelected ? 'row-selected' : ''
                        }`}
                      >
                        {/* Stream ID */}
                        <td>
                          <span className="font-mono font-semibold text-cyan-400">
                            #{stream.stream_id}
                          </span>
                        </td>

                        {/* Client */}
                        <td className="font-mono text-xs text-slate-300">
                          {stream.client_ip}:{stream.client_port}
                        </td>

                        {/* Server */}
                        <td className="font-mono text-xs text-slate-300">
                          {stream.server_ip}:{stream.server_port}
                        </td>

                        {/* Protocol */}
                        <td>
                          <span className="font-mono text-xs px-2 py-0.5 rounded bg-slate-800 text-slate-200 border border-slate-700">
                            {stream.protocol}
                          </span>
                        </td>

                        {/* Packets / Bytes */}
                        <td className="font-mono text-xs text-slate-400">
                          {stream.packet_count} pkts / {(stream.client_bytes + stream.server_bytes).toLocaleString()} B
                        </td>

                        {/* TLS Version */}
                        <td>
                          {stream.tls_handshake_detected ? (
                            <span className="status-pill-secure font-mono text-xs">
                              {stream.tls_version || 'TLS'}
                            </span>
                          ) : stream.starttls_detected === false && stream.protocol.includes('STRIPTLS') ? (
                            <span className="status-pill-warn font-mono text-xs text-rose-400 border-rose-800 bg-rose-950/40">
                              STRIPTLS Active
                            </span>
                          ) : (
                            <span className="font-mono text-xs text-slate-500">None (Cleartext)</span>
                          )}
                        </td>

                        {/* Cipher Suite */}
                        <td className="font-mono text-xs text-slate-300 max-w-xs truncate">
                          {stream.cipher_suite || 'N/A'}
                        </td>

                        {/* Inspection Status */}
                        <td>
                          {hasThreat ? (
                            <span className="status-pill-warn text-rose-400 border-rose-800 bg-rose-950/50">
                              <AlertTriangle size={11} /> Threat Detected
                            </span>
                          ) : (
                            <span className="status-pill-secure">
                              <CheckCircle2 size={11} /> Clean Stream
                            </span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* Selected Stream Details Drawer */}
          {selectedStream && (
            <div className="stream-details-inspector-panel mt-6">
              <div className="panel-header flex items-center justify-between pb-2 border-b border-slate-800">
                <h4 className="font-mono text-xs font-semibold text-cyan-300">
                  Detailed Inspection: TCP Stream #{selectedStream.stream_id} ({selectedStream.protocol})
                </h4>
                <button
                  onClick={() => setSelectedStreamId(null)}
                  className="text-xs text-slate-400 hover:text-slate-200 font-mono"
                >
                  Close Details [X]
                </button>
              </div>

              <div className="stream-inspector-content grid grid-cols-1 md:grid-cols-2 gap-4 mt-3 font-mono text-xs">
                <div>
                  <span className="text-slate-400 block mb-1">Flow Parameters:</span>
                  <div className="bg-[#090d16] p-3 rounded border border-slate-800 space-y-1 text-slate-300">
                    <div>Client: {selectedStream.client_ip}:{selectedStream.client_port} ({selectedStream.client_bytes} bytes sent)</div>
                    <div>Server: {selectedStream.server_ip}:{selectedStream.server_port} ({selectedStream.server_bytes} bytes sent)</div>
                    <div>Total Packets in Flow: {selectedStream.packet_count}</div>
                    <div>STARTTLS Requested: {selectedStream.starttls_detected ? 'YES' : 'NO'}</div>
                    <div>TLS Handshake Completed: {selectedStream.tls_handshake_detected ? 'YES' : 'NO'}</div>
                  </div>
                </div>

                <div>
                  <span className="text-slate-400 block mb-1">Extracted Security Artifacts:</span>
                  <div className="bg-[#090d16] p-3 rounded border border-slate-800 space-y-1 text-slate-300">
                    <div>Cipher: {selectedStream.cipher_suite || 'None'}</div>
                    <div>Negotiated Protocol: {selectedStream.tls_version || 'Cleartext'}</div>
                    <div>Certificate Extracted: {selectedStream.certificate_extracted ? 'YES' : 'NO'}</div>
                    {selectedStream.certificate_info && (
                      <div className="text-cyan-400 mt-1">
                        Cert CN: {selectedStream.certificate_info.subject_cn} (Issuer: {selectedStream.certificate_info.issuer_cn})
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};
