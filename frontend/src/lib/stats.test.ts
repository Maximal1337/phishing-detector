import { describe, expect, it } from "vitest";

import type { HistoryItem, Indicator } from "../api/types";
import { defangDomain, formatUtc, sentTextBytes, utf8Bytes } from "./format";
import {
  NO_FILTER,
  byCategory,
  filterHistory,
  highlighted,
  noSenderDomainShare,
  scansPerDay,
  scoreHistogram,
  signalIds,
  topSignals,
  verdictCounts,
} from "./stats";

function row(overrides: Partial<HistoryItem>): HistoryItem {
  return {
    scanned_at: "2026-12-18T10:00:00+00:00",
    email_sha256: "a".repeat(64),
    sender_domain: "shop.example.net",
    verdict: "likely_legitimate",
    score: 0,
    signals: [],
    scanned_by: "amy",
    ...overrides,
  };
}

const ROWS: HistoryItem[] = [
  row({ verdict: "phishing", score: 100, signals: ["links.ip_host", "auth.dmarc_pass"], scanned_at: "2026-12-17T23:59:59.5+00:00" }),
  row({ verdict: "suspicious", score: 25, signals: ["content.urgency"], sender_domain: "bank.example" }),
  row({ verdict: "likely_legitimate", score: 9, signals: ["auth.dmarc_pass"], sender_domain: null }),
  row({ verdict: "phishing", score: 50, signals: ["links.ip_host", "links.ip_host"] }),
];

describe("the history filters", () => {
  it("filter by verdict, domain and signal together", () => {
    expect(filterHistory(ROWS, NO_FILTER)).toHaveLength(4);
    expect(filterHistory(ROWS, { ...NO_FILTER, verdict: "phishing" })).toHaveLength(2);
    expect(filterHistory(ROWS, { ...NO_FILTER, domain: " BANK " })).toHaveLength(1);
    expect(filterHistory(ROWS, { ...NO_FILTER, domain: "bank[.]example" })).toHaveLength(1); // as the table shows it
    expect(filterHistory(ROWS, { ...NO_FILTER, domain: "example" })).toHaveLength(3); // body-only rows have no domain
    expect(filterHistory(ROWS, { verdict: "phishing", domain: "shop", signal: "auth.dmarc_pass" })).toHaveLength(1);
    expect(signalIds(ROWS)).toEqual(["auth.dmarc_pass", "content.urgency", "links.ip_host"]);
  });
});

describe("the dashboard's numbers", () => {
  it("count verdicts, days in UTC, score bands and signals", () => {
    expect(verdictCounts(ROWS)).toEqual([
      { label: "phishing", count: 2 },
      { label: "suspicious", count: 1 },
      { label: "likely_legitimate", count: 1 },
    ]);
    expect(scansPerDay(ROWS)).toEqual([
      { label: "2026-12-17", count: 1 },
      { label: "2026-12-18", count: 3 },
    ]);
    const bands = scoreHistogram(ROWS);
    expect(bands).toHaveLength(10);
    expect(bands[0]).toEqual({ label: "0-9", count: 1 });
    expect(bands[2]).toEqual({ label: "20-29", count: 1 });
    expect(bands[5]).toEqual({ label: "50-59", count: 1 });
    expect(bands[9]).toEqual({ label: "90-100", count: 1 }); // 100 is in the last band
    expect(topSignals(ROWS)).toEqual([
      { label: "auth.dmarc_pass", count: 2 },
      { label: "links.ip_host", count: 2 }, // a signal counts once per scan
      { label: "content.urgency", count: 1 },
    ]);
    expect(noSenderDomainShare(ROWS)).toBe(0.25);
    expect(noSenderDomainShare([])).toBe(0);
  });
});

describe("the result's signals", () => {
  const indicators: Indicator[] = [
    { id: "auth.dmarc_pass", category: "auth", weight: 0, reason: "", evidence: [] },
    { id: "links.ip_host", category: "links", weight: 30, reason: "", evidence: [] },
    { id: "content.urgency", category: "content", weight: 10, reason: "", evidence: [] },
    { id: "links.shortener", category: "links", weight: 15, reason: "", evidence: [] },
  ];

  it("highlight the three heaviest and group by the id's prefix", () => {
    expect(highlighted(indicators).map((i) => i.id)).toEqual(["links.ip_host", "links.shortener", "content.urgency"]);
    // Weight-0 ones fill the list when fewer than three have weight.
    expect(highlighted(indicators.slice(0, 2)).map((i) => i.id)).toEqual(["links.ip_host", "auth.dmarc_pass"]);
    expect(byCategory(indicators).map(([category, items]) => [category, items.length])).toEqual([
      ["auth", 1],
      ["links", 2],
      ["content", 1],
    ]);
  });
});

describe("formatting", () => {
  it("defangs, shows UTC and counts UTF-8 bytes", () => {
    expect(defangDomain("examp1ebank.test")).toBe("examp1ebank[.]test");
    expect(formatUtc("2026-12-18T10:01:02.345678+00:00")).toBe("2026-12-18 10:01:02 UTC");
    expect(utf8Bytes("é".repeat(10))).toBe(20);
  });

  it("counts pasted text as the browser sends it: every line break as CRLF", () => {
    expect(sentTextBytes("a\nb\r\nc\rd")).toBe(10);
    expect(sentTextBytes("y".repeat(499_997) + "\n\n")).toBe(500_001); // over the 500,000-byte limit
  });
});
