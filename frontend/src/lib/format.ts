import type { Verdict } from "../api/types";

/** A domain as plain, unlinkable text: "." becomes "[.]" (phishing_detector/checks/common.py defang_domain). */
export function defangDomain(domain: string): string {
  return domain.replaceAll(".", "[.]");
}

export function verdictLabel(verdict: Verdict): string {
  return { phishing: "Phishing", suspicious: "Suspicious", likely_legitimate: "Likely legitimate" }[verdict];
}

/** "2026-12-18 10:01:02 UTC" from the API's ISO time (always +00:00). */
export function formatUtc(iso: string): string {
  const time = new Date(iso);
  if (Number.isNaN(time.getTime())) {
    return iso;
  }
  return time.toISOString().slice(0, 19).replace("T", " ") + " UTC";
}

/** The UTC day of an ISO time, "2026-12-18". */
export function utcDay(iso: string): string {
  const time = new Date(iso);
  return Number.isNaN(time.getTime()) ? "unknown" : time.toISOString().slice(0, 10);
}

/** The UTF-8 size of a string. */
export function utf8Bytes(text: string): number {
  return new TextEncoder().encode(text).length;
}

/**
 * The size of pasted text as the API counts it: the browser sends a multipart text field with CRLF line breaks, while
 * a textarea's value holds LF only, so each line break counts two bytes.
 */
export function sentTextBytes(text: string): number {
  return utf8Bytes(text.replace(/\r\n|\r|\n/g, "\r\n"));
}

/** The part of an indicator id before the first dot: "links.ip_host" is in "links". */
export function categoryOf(id: string): string {
  const dot = id.indexOf(".");
  return dot < 0 ? id : id.slice(0, dot);
}
