// Same-origin calls to the frozen /api/*. The browser sends the cached Basic credentials itself (credentials:
// "same-origin"); nothing here stores or reads them. Every call carries its own X-Request-Id, which the API logs, so a
// problem seen in the UI can be found in the API's and the detector's log lines.

import { isHistory, isScanResult, isVersionInfo, type HistoryItem, type ScanResult, type VersionInfo } from "./types";

export const MAX_FILE_BYTES = 1024 * 1024; // the API refuses larger uploads (413)
export const MAX_TEXT_BYTES = 500_000; // and larger pasted text

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export function newRequestId(): string {
  return crypto.randomUUID().replaceAll("-", "");
}

/** The error text, as the old UI showed it (webapp/static/app.js): the server's message, else "Error <status>". */
async function failure(response: Response): Promise<ApiError> {
  let message = `Error ${response.status}`;
  try {
    const body: unknown = await response.json();
    if (typeof body === "object" && body !== null && "error" in body && typeof body.error === "string" && body.error) {
      message = body.error;
    }
  } catch {
    // not JSON: keep "Error <status>"
  }
  return new ApiError(response.status, message);
}

async function call(path: string, init: RequestInit = {}): Promise<unknown> {
  let response: Response;
  try {
    response = await fetch(path, {
      ...init,
      credentials: "same-origin",
      headers: { "X-Request-Id": newRequestId() },
    });
  } catch {
    throw new ApiError(0, "The request failed.");
  }
  if (!response.ok) {
    throw await failure(response);
  }
  try {
    return (await response.json()) as unknown;
  } catch {
    throw new ApiError(response.status, "The request failed.");
  }
}

function unexpected(): ApiError {
  return new ApiError(0, "The server sent an answer this page can't read.");
}

/**
 * The scan form as the API reads it: always multipart (never JSON), so a browser sends pasted line breaks as CRLF and a
 * paste keeps today's SHA-256, cache key and history identity. An empty or missing file isn't sent (app.js:72-74).
 */
export function scanForm(text: string, file: File | null): FormData {
  const form = new FormData();
  if (file && file.size > 0) {
    form.append("email", file, file.name || "email.eml");
  }
  form.append("text", text);
  return form;
}

export async function scan(text: string, file: File | null): Promise<ScanResult> {
  const body = await call("/api/scan", { method: "POST", body: scanForm(text, file) });
  if (!isScanResult(body)) {
    throw unexpected();
  }
  return body;
}

export const HISTORY_LIMIT = 100;

export async function history(): Promise<HistoryItem[]> {
  const body = await call(`/api/history?limit=${HISTORY_LIMIT}`);
  if (!isHistory(body)) {
    throw unexpected();
  }
  return body.scans;
}

export async function version(): Promise<VersionInfo> {
  const body = await call("/api/version");
  if (!isVersionInfo(body)) {
    throw unexpected();
  }
  return body;
}
