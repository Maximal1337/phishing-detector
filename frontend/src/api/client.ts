// Same-origin calls to /api/*. The browser sends the sign-in cookies itself (credentials: "same-origin"); no script can
// read them, and nothing here stores a password. Every call carries its own X-Request-Id, which the API logs, so a
// problem seen in the UI can be found in the API's and the detector's log lines.

import { isHistory, isNewPasswordRequired, isScanResult, isTemporaryPassword, isUserAnswer, isUserList, isVersionInfo,
  type HistoryItem, type Person, type Role, type ScanResult, type UserList, type VersionInfo } from "./types";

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
 * The error text: the server's message; "Error <status>" for JSON
 * without one; "The request failed." for a body that isn't JSON, such as a proxy's HTML error page.
 */
function failure(response: Response, body: unknown): ApiError {
  if (typeof body === "object" && body !== null && "error" in body && typeof body.error === "string" && body.error) {
    return new ApiError(response.status, body.error);
  }
  return new ApiError(response.status, `Error ${response.status}`);
}

async function call(path: string, init: { method?: string; body?: FormData; json?: unknown; timeoutMs?: number } = {}): Promise<unknown> {
  // Our clock starts before the upload. Leave room for it plus the 60 s CloudFront and ALB timeouts.
  const { json, timeoutMs = 120_000, ...rest } = init;
  const sent = json === undefined ? rest : { ...rest, body: JSON.stringify(json) };
  // Keep the deadline active through the response body. A timed-out write may already have succeeded.
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);
  let response: Response | undefined;
  let body: unknown;
  try {
    response = await fetch(path, {
      ...sent,
      signal: controller.signal,
      credentials: "same-origin",
      headers: { "X-Request-Id": newRequestId(), ...(json === undefined ? {} : { "Content-Type": "application/json" }) },
    });
    body = await response.json();
  } catch {
    const message = controller.signal.aborted ? "The request timed out." : "The request failed.";
    throw new ApiError(response?.status ?? 0, message);
  } finally {
    window.clearTimeout(timer);
  }
  if (!response.ok) {
    throw failure(response, body);
  }
  return body;
}

function unexpected(): ApiError {
  return new ApiError(0, "The server sent an answer this page can't read.");
}

/**
 * The scan form as the API reads it: always multipart (never JSON), so a browser sends pasted line breaks as CRLF and a
 * paste keeps today's SHA-256, cache key and history identity. An empty or missing file isn't sent.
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

/** Who is signed in; an ApiError with status 401 when nobody is. */
export async function session(): Promise<Person> {
  const body = await call("/api/session");
  if (!isUserAnswer(body)) {
    throw unexpected();
  }
  return body.user;
}

/** Signs in; null when the password is a temporary one, which must come back together with a new one. */
export async function signIn(name: string, password: string, newPassword?: string): Promise<Person | null> {
  const json = { name, password, ...(newPassword === undefined ? {} : { new_password: newPassword }) };
  const body = await call("/api/session", { method: "POST", json });
  if (isNewPasswordRequired(body)) {
    return null;
  }
  if (!isUserAnswer(body)) {
    throw unexpected();
  }
  return body.user;
}

/** Signs this browser out. The API answers within a few seconds even when Cognito doesn't; after 10 nobody will. */
export async function signOut(): Promise<void> {
  await call("/api/session", { method: "DELETE", timeoutMs: 10_000 });
}

/** Everybody in the admin's own organisation. */
export async function users(): Promise<UserList> {
  const body = await call("/api/users");
  if (!isUserList(body)) {
    throw unexpected();
  }
  return body;
}

/** Makes a person. Only the password is asked of the answer, because no other answer will ever hold it. */
export async function addUser(login: string, role: Role): Promise<{ login: string; password: string }> {
  const body = await call("/api/users", { method: "POST", json: { login, role } });
  if (!isTemporaryPassword(body)) {
    throw unexpected();
  }
  return { login: login.trim().toLowerCase(), password: body.temporary_password }; // the login as the API tidies it
}

export async function changeUser(id: string, change: { role: Role } | { disabled: boolean }): Promise<void> {
  await call(`/api/users/${id}`, { method: "PATCH", json: change });
}

/** Gives the person a new temporary password. */
export async function resetPassword(id: string): Promise<string> {
  const body = await call(`/api/users/${id}/password`, { method: "POST" });
  if (!isTemporaryPassword(body)) {
    throw unexpected();
  }
  return body.temporary_password;
}

/** Changes the own password; every browser of this person is then signed out, this one too. */
export async function changePassword(current: string, chosen: string): Promise<void> {
  await call("/api/session/password", { method: "PUT", json: { current, new: chosen } });
}
