// Filters and the dashboard's numbers, computed in the browser over the latest 100 scans: the API has no query or
// aggregate endpoints. The pages say so: these are not totals of the whole history.

import type { HistoryItem, Indicator, Verdict } from "../api/types";
import { categoryOf, utcDay } from "./format";

export interface HistoryFilter {
  verdict: Verdict | "";
  domain: string;
  signal: string;
}

export const NO_FILTER: HistoryFilter = { verdict: "", domain: "", signal: "" };

export function filterHistory(rows: HistoryItem[], filter: HistoryFilter): HistoryItem[] {
  // The table shows domains defanged ("bank[.]example"), so a domain typed as shown matches too.
  const domain = filter.domain.trim().toLowerCase().replaceAll("[.]", ".");
  return rows.filter(
    (row) =>
      (!filter.verdict || row.verdict === filter.verdict) &&
      (!domain || (row.sender_domain ?? "").toLowerCase().includes(domain)) &&
      (!filter.signal || row.signals.includes(filter.signal)),
  );
}

/** Every signal id in the rows, sorted: the choices of the signal filter. */
export function signalIds(rows: HistoryItem[]): string[] {
  return [...new Set(rows.flatMap((row) => row.signals))].sort();
}

export interface Count {
  label: string;
  count: number;
}

export function verdictCounts(rows: HistoryItem[]): Count[] {
  const verdicts: Verdict[] = ["phishing", "suspicious", "likely_legitimate"];
  return verdicts.map((verdict) => ({ label: verdict, count: rows.filter((row) => row.verdict === verdict).length }));
}

/** Scans per UTC day, oldest day first. */
export function scansPerDay(rows: HistoryItem[]): Count[] {
  const days = new Map<string, number>();
  for (const row of rows) {
    const day = utcDay(row.scanned_at);
    days.set(day, (days.get(day) ?? 0) + 1);
  }
  return [...days.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([label, count]) => ({ label, count }));
}

/** Scores in ten bands: 0-9, 10-19, ..., 90-100 (a score of 100 is in the last band). */
export function scoreHistogram(rows: HistoryItem[]): Count[] {
  const bands = Array.from({ length: 10 }, (_, i) => ({ label: i === 9 ? "90-100" : `${i * 10}-${i * 10 + 9}`, count: 0 }));
  for (const row of rows) {
    const band = bands[Math.min(9, Math.max(0, Math.floor(row.score / 10)))];
    if (band) {
      band.count += 1;
    }
  }
  return bands;
}

/** The ten signals seen most often, most frequent first (ties by id). */
export function topSignals(rows: HistoryItem[], limit = 10): Count[] {
  const counts = new Map<string, number>();
  for (const row of rows) {
    for (const signal of new Set(row.signals)) {
      counts.set(signal, (counts.get(signal) ?? 0) + 1);
    }
  }
  return [...counts.entries()]
    .map(([label, count]) => ({ label, count }))
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label))
    .slice(0, limit);
}

/**
 * The share of scans without a sender domain, 0..1: body-only scans, and emails whose From has no domain. The history
 * has no input type, so the two can't be told apart.
 */
export function noSenderDomainShare(rows: HistoryItem[]): number {
  return rows.length ? rows.filter((row) => row.sender_domain === null).length / rows.length : 0;
}

/** The three indicators with the highest weight. Weight-0 ones fill the list when fewer than three have weight. */
export function highlighted(indicators: Indicator[]): Indicator[] {
  return [...indicators].sort((a, b) => b.weight - a.weight).slice(0, 3);
}

/** Indicators grouped by category (the id's prefix), in the order the categories first appear. */
export function byCategory(indicators: Indicator[]): [string, Indicator[]][] {
  const groups = new Map<string, Indicator[]>();
  for (const indicator of indicators) {
    const category = categoryOf(indicator.id);
    groups.set(category, [...(groups.get(category) ?? []), indicator]);
  }
  return [...groups.entries()];
}
