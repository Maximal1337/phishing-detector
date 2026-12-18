// Same-origin calls to the frozen /api/*. The browser sends the cached Basic credentials itself (credentials:
// "same-origin"); nothing here stores or reads them. Every call carries its own X-Request-Id, which the API logs, so a
// problem seen in the UI can be found in the API's and the detector's log lines.

import { isHistory, isScanResult, isVersionInfo, type HistoryItem, type ScanResult, type VersionInfo } from "./types";

// The API refuses a whole request body of 1,048,576 bytes or more (413), so a file near this size is refused too: the
// form's framing adds a few hundred bytes.
export const MAX_FILE_BYTES = 1024 * 1024;
// The API refuses a pasted text part of more than 500,000 bytes (413), as the browser sends it (CRLF line breaks).
export const MAX_TEXT_BYTES = 500_000;

export class ApiError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

/**
 * 32 random hex characters, the API's request id pattern. getRandomValues works in every context; randomUUID exists
 * only in secure ones (HTTPS or localhost), so a page opened over plain HTTP from another host would fail every call.
 */
export function newRequestId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

/**
 * The error text, as the old UI showed it (webapp/static/app.js): the server's message; "Error <status>" for JSON
 * without one; "The request failed." for a body that isn't JSON, such as a proxy's HTML error page.
 */
async function failure(response: Response): Promise<ApiError> {
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    return new ApiError(response.status, "The request failed.");
  }
  if (typeof body === "object" && body !== null && "error" in body && typeof body.error === "string" && body.error) {
    return new ApiError(response.status, body.error);
  }
  return new ApiError(response.status, `Error ${response.status}`);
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
 * The scan page passes only the open tab's input: the text with no file, or the file with empty text.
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
