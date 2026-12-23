import { useQuery } from "@tanstack/react-query";
import { useId, useState } from "react";

import { ApiError, HISTORY_LIMIT, history } from "../api/client";
import type { HistoryItem, Person, Verdict } from "../api/types";
import { Banner, Card, Chip, VerdictBadge } from "../components/ui";
import { defangDomain, formatUtc, verdictLabel } from "../lib/format";
import { NO_FILTER, filterHistory, signalIds, type HistoryFilter } from "../lib/stats";

export function useHistory() {
  return useQuery({ queryKey: ["history"], queryFn: history });
}

// The API's text when the database is down (web/ScanController). Other 503s, such as the sign-in service being down,
// say themselves what is wrong.
const DATABASE_DOWN = "the scan history is unavailable";

export function HistoryProblem({ error }: { error: unknown }) {
  const passing = error instanceof ApiError && error.status === 503;
  return (
    <Banner tone={passing ? "amber" : "red"}>
      {passing && error.message === DATABASE_DOWN
        ? "The scan history is unavailable right now. Scans still work; their verdicts stay cautious until it is back."
        : error instanceof ApiError
          ? error.message
          : "The request failed."}
    </Banner>
  );
}

export function HistoryPage({ person }: { person: Person }) {
  const query = useHistory();
  const [filter, setFilter] = useState<HistoryFilter>(NO_FILTER);
  const ids = { verdict: useId(), domain: useId(), signal: useId() };
  const rows = query.data ?? [];
  const shown = filterHistory(rows, filter);
  const onlyOwn = person.role === "employee";
  const title = onlyOwn ? `Your latest ${HISTORY_LIMIT} scans` : `The latest ${HISTORY_LIMIT} scans of ${person.organisation}`;

  return (
    <Card title={title}>
      {query.isPending ? <p role="status" className="text-sm text-slate-600">Loading…</p> : null}
      {query.isError ? <HistoryProblem error={query.error} /> : null}
      {query.isSuccess ? (
        <div className="space-y-3">
          <p className="text-xs text-slate-600">
            Filters apply to these {rows.length} {rows.length === 1 ? "scan" : "scans"} in your browser, not to the whole history.
          </p>
          <div className="flex flex-wrap gap-4 text-sm">
            <div>
              <label htmlFor={ids.verdict} className="mb-1 block text-slate-700">Verdict</label>
              <select
                id={ids.verdict}
                value={filter.verdict}
                onChange={(event) => setFilter({ ...filter, verdict: event.target.value as Verdict | "" })}
                className="rounded-md border border-slate-300 px-2 py-1"
              >
                <option value="">All</option>
                {(["phishing", "suspicious", "likely_legitimate"] as const).map((verdict) => (
                  <option key={verdict} value={verdict}>{verdictLabel(verdict)}</option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor={ids.domain} className="mb-1 block text-slate-700">Domain contains</label>
              <input
                id={ids.domain}
                value={filter.domain}
                onChange={(event) => setFilter({ ...filter, domain: event.target.value })}
                className="rounded-md border border-slate-300 px-2 py-1"
              />
            </div>
            <div>
              <label htmlFor={ids.signal} className="mb-1 block text-slate-700">Signal</label>
              <select
                id={ids.signal}
                value={filter.signal}
                onChange={(event) => setFilter({ ...filter, signal: event.target.value })}
                className="rounded-md border border-slate-300 px-2 py-1"
              >
                <option value="">Any</option>
                {signalIds(rows).map((id) => (
                  <option key={id} value={id}>{id}</option>
                ))}
              </select>
            </div>
          </div>
          <p role="status" aria-live="polite" className="text-sm text-slate-600">
            {shown.length} of {rows.length} scans shown
          </p>
          <HistoryTable rows={shown} withNames={!onlyOwn} />
        </div>
      ) : null}
    </Card>
  );
}

export function HistoryTable({ rows, withNames }: { rows: HistoryItem[]; withNames: boolean }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b border-slate-200 text-left text-slate-600">
            <th className="py-1.5 pr-3 font-medium">Time (UTC)</th>
            {withNames ? <th className="py-1.5 pr-3 font-medium">Scanned by</th> : null}
            <th className="py-1.5 pr-3 font-medium">Sender domain</th>
            <th className="py-1.5 pr-3 font-medium">Verdict</th>
            <th className="py-1.5 pr-3 font-medium">Score</th>
            <th className="py-1.5 font-medium">Signals</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row, n) => (
            <tr key={`${row.email_sha256}-${row.scanned_at}-${n}`} className="border-b border-slate-100 align-top">
              <td className="whitespace-nowrap py-1.5 pr-3 tabular-nums">{formatUtc(row.scanned_at)}</td>
              {withNames ? <td className="py-1.5 pr-3">{row.scanned_by}</td> : null}
              <td className="py-1.5 pr-3 font-mono text-xs">{row.sender_domain ? defangDomain(row.sender_domain) : "(body only)"}</td>
              <td className="py-1.5 pr-3"><VerdictBadge verdict={row.verdict} /></td>
              <td className="py-1.5 pr-3 tabular-nums">{row.score}</td>
              <td className="py-1.5">
                <span className="flex flex-wrap gap-1">
                  {row.signals.map((signal) => (
                    <Chip key={signal}>{signal}</Chip>
                  ))}
                </span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {rows.length === 0 ? <p className="py-3 text-sm text-slate-600">No scans match.</p> : null}
    </div>
  );
}
