import axios from "axios";
import {PcapAnalysisResponse, ProtocolAuditResult, ScanResponse} from "./types";
import {getMockScanData, mockPcapAnalysis} from "./mockData";

const BASE_URL = import.meta.env.VITE_API_BASE_URL || "http://localhost:8001";

export const apiClient = axios.create({
  baseURL: BASE_URL,
  timeout: 10000,
  headers: {
    "Content-Type": "application/json",
  },
});

export async function checkBackendHealth(): Promise<boolean> {
  try {
    const res = await apiClient.get("/health", {timeout: 2500});
    return res.status === 200;
  } catch {
    return false;
  }
}

export async function scanDomain(
  domain: string,
): Promise<{data: ScanResponse; isFallback: boolean; error?: string}> {
  try {
    const res = await apiClient.post<ScanResponse>(
      "/api/scan",
      {domain},
      {timeout: 60000},
    );
    return {data: res.data, isFallback: false};
  } catch (err: any) {
    const message =
      err.response?.data?.detail || err.message || "API Unreachable";
    console.warn(
      `[AegisCrypta API] Scan request failed (${message}). Falling back to simulation mode.`,
    );
    return {
      data: getMockScanData(domain),
      isFallback: true,
      error: message,
    };
  }
}

export async function scanPcap(
  file: File,
): Promise<{data: PcapAnalysisResponse; isFallback: boolean; error?: string}> {
  try {
    const formData = new FormData();
    formData.append("file", file);
    const res = await apiClient.post<PcapAnalysisResponse>(
      "/api/scan/pcap",
      formData,
      {
        headers: {
          "Content-Type": "multipart/form-data",
        },
        timeout: 20000,
      },
    );
    return {data: res.data, isFallback: false};
  } catch (err: any) {
    const message =
      err.response?.data?.detail || err.message || "API Unreachable";
    console.warn(
      `[AegisCrypta API] PCAP scan request failed (${message}). Falling back to simulation mode.`,
    );
    return {
      data: {
        ...mockPcapAnalysis,
        filename: file.name,
        processed_at: new Date().toISOString(),
      },
      isFallback: true,
      error: message,
    };
  }
}

export async function probeHost(
  host: string,
  port = 25,
  protocol = "smtp",
  useStarttls = true,
): Promise<{data: ProtocolAuditResult | null; isFallback: boolean}> {
  try {
    const res = await apiClient.post<ProtocolAuditResult>("/api/crypto/probe", {
      host,
      port,
      protocol,
      use_starttls: useStarttls,
    });
    return {data: res.data, isFallback: false};
  } catch {
    return {data: null, isFallback: true};
  }
}

export async function fetchPdfReport(domain: string): Promise<Blob | null> {
  try {
    const res = await apiClient.post(
      "/api/scan/pdf",
      {domain},
      {
        responseType: "blob",
        timeout: 15000,
      },
    );
    return new Blob([res.data], {type: "application/pdf"});
  } catch (err) {
    console.warn("[AegisCrypta API] PDF endpoint failed or unavailable:", err);
    return null;
  }
}
