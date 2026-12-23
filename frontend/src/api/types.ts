// The public API (/api/*), written by hand in its own snake_case. The type guards check the shape of what the
// server sends before the UI uses it; the tests run them on responses the contract suite recorded (api/fixtures).

export type Verdict = "phishing" | "suspicious" | "likely_legitimate";
export type HistoryStatus = "ok" | "unavailable" | "skipped";

export interface Indicator {
  id: string;
  category: string;
  weight: number;
  reason: string;
  evidence: string[];
}

export interface ScanResult {
  input_type: "email" | "body_only";
  verdict: Verdict;
  score: number;
  indicators: Indicator[];
  notes: string[];
  sender_domain: string | null;
  email_sha256: string;
  history_status: HistoryStatus;
  raised_from: Verdict | null;
  raise_reason: string | null;
  cached: boolean;
}

export interface HistoryItem {
  scanned_at: string;
  email_sha256: string;
  sender_domain: string | null;
  verdict: Verdict;
  score: number;
  signals: string[];
  scanned_by: string;
}

export interface VersionInfo {
  version: string;
  rules_version: string;
}

export type Role = "admin" | "analyst" | "employee";

/** Who is signed in. The browser holds only cookies that no script can read; this is all the page knows. */
export interface Person {
  id: string;
  login: string;
  organisation: string;
  role: Role;
}

/** Somebody of the admin's organisation. No role: a change of it broke off, and until it is set again they can't get in. */
export interface User {
  id: string;
  login: string;
  role: Role | null;
  disabled: boolean;
  must_change_password: boolean;
}

export interface UserList {
  users: User[];
  truncated: boolean;
}

export const ROLES: readonly Role[] = ["employee", "analyst", "admin"];

const VERDICTS: readonly string[] = ["phishing", "suspicious", "likely_legitimate"];
const HISTORY_STATUSES: readonly string[] = ["ok", "unavailable", "skipped"];

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function isVerdict(value: unknown): value is Verdict {
  return typeof value === "string" && VERDICTS.includes(value);
}

function isScore(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= 100;
}

function isNullableString(value: unknown): value is string | null {
  return value === null || typeof value === "string";
}

export function isIndicator(value: unknown): value is Indicator {
  return (
    isObject(value) &&
    typeof value.id === "string" &&
    typeof value.category === "string" &&
    typeof value.weight === "number" &&
    typeof value.reason === "string" &&
    isStringArray(value.evidence)
  );
}

export function isScanResult(value: unknown): value is ScanResult {
  return (
    isObject(value) &&
    (value.input_type === "email" || value.input_type === "body_only") &&
    isVerdict(value.verdict) &&
    isScore(value.score) &&
    Array.isArray(value.indicators) &&
    value.indicators.every(isIndicator) &&
    isStringArray(value.notes) &&
    isNullableString(value.sender_domain) &&
    typeof value.email_sha256 === "string" &&
    typeof value.history_status === "string" &&
    HISTORY_STATUSES.includes(value.history_status) &&
    (value.raised_from === null || isVerdict(value.raised_from)) &&
    isNullableString(value.raise_reason) &&
    typeof value.cached === "boolean"
  );
}

export function isHistoryItem(value: unknown): value is HistoryItem {
  return (
    isObject(value) &&
    typeof value.scanned_at === "string" &&
    typeof value.email_sha256 === "string" &&
    isNullableString(value.sender_domain) &&
    isVerdict(value.verdict) &&
    isScore(value.score) &&
    isStringArray(value.signals) &&
    typeof value.scanned_by === "string"
  );
}

export function isHistory(value: unknown): value is { scans: HistoryItem[] } {
  return isObject(value) && Array.isArray(value.scans) && value.scans.every(isHistoryItem);
}

export function isVersionInfo(value: unknown): value is VersionInfo {
  return isObject(value) && typeof value.version === "string" && typeof value.rules_version === "string";
}

function isRole(value: unknown): value is Role {
  return (ROLES as readonly unknown[]).includes(value);
}

function isPerson(value: unknown): value is Person {
  return (
    isObject(value) &&
    typeof value.id === "string" &&
    typeof value.login === "string" &&
    typeof value.organisation === "string" &&
    isRole(value.role)
  );
}

function isUser(value: unknown): value is User {
  return (
    isObject(value) &&
    typeof value.id === "string" &&
    typeof value.login === "string" &&
    (value.role === null || isRole(value.role)) &&
    typeof value.disabled === "boolean" &&
    typeof value.must_change_password === "boolean"
  );
}

export function isUserList(value: unknown): value is UserList {
  return isObject(value) && Array.isArray(value.users) && value.users.every(isUser) && typeof value.truncated === "boolean";
}

export function isTemporaryPassword(value: unknown): value is { temporary_password: string } {
  return isObject(value) && typeof value.temporary_password === "string";
}

export function isUserAnswer(value: unknown): value is { user: Person } {
  return isObject(value) && isPerson(value.user);
}

export function isNewPasswordRequired(value: unknown): boolean {
  return isObject(value) && value.new_password_required === true;
}
