import { HISTORY_LIMIT } from "../api/client";
import { BarList, Card } from "../components/ui";
import { verdictLabel } from "../lib/format";
import { noSenderDomainShare, scansPerDay, scoreHistogram, topSignals, verdictCounts } from "../lib/stats";
import type { Verdict } from "../api/types";
import { HistoryProblem, useHistory } from "./HistoryPage";

export function DashboardPage() {
  const query = useHistory();
  const rows = query.data ?? [];
  return (
    <div className="space-y-4">
      <p className="text-sm text-slate-600">
        Computed in your browser from the latest {HISTORY_LIMIT} scans ({rows.length} loaded), not from the whole history.
      </p>
      {query.isPending ? <p role="status" className="text-sm text-slate-600">Loading…</p> : null}
      {query.isError ? <HistoryProblem error={query.error} /> : null}
      {query.isSuccess ? (
        <div className="grid gap-4 md:grid-cols-2">
          <Card title="Verdicts">
            <BarList label="Verdicts" rows={verdictCounts(rows).map((row) => ({ ...row, label: verdictLabel(row.label as Verdict) }))} />
          </Card>
          <Card title="No sender domain">
            <p className="text-2xl font-semibold tabular-nums text-slate-900">{Math.round(noSenderDomainShare(rows) * 100)} %</p>
            <p className="text-sm text-slate-600">body-only scans, or emails whose From has no domain</p>
          </Card>
          <Card title="Scans per day (UTC)">
            <BarList label="Scans per day" rows={scansPerDay(rows)} />
          </Card>
          <Card title="Scores">
            <BarList label="Score histogram" rows={scoreHistogram(rows)} />
          </Card>
          <Card title="Top signals">
            <BarList label="Top signals" rows={topSignals(rows)} />
          </Card>
        </div>
      ) : null}
    </div>
  );
}
