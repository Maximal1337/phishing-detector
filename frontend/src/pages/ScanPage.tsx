import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { ApiError, MAX_FILE_BYTES, MAX_TEXT_BYTES, scan } from "../api/client";
import type { ScanResult } from "../api/types";
import { Banner, Button, Card, Chip, FileDrop, ScoreBar, Toggle, VerdictBadge, WeightBar } from "../components/ui";
import { defangDomain, sentTextBytes, verdictLabel } from "../lib/format";
import { byCategory, highlighted } from "../lib/stats";

type Mode = "paste" | "upload";

// A file this close to the 1 MiB request limit may be refused: the form's framing adds a few hundred bytes.
const FILE_WARNING_BYTES = MAX_FILE_BYTES - 1024;

export function ScanPage() {
  const queryClient = useQueryClient();
  const [mode, setMode] = useState<Mode>("paste");
  const [text, setText] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [pickerKey, setPickerKey] = useState(0); // a new picker after "Clear file", so the same file can be chosen again
  const mutation = useMutation({
    mutationFn: (input: { text: string; file: File | null }) => scan(input.text, input.file),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ["history"] }),
  });

  const textBytes = sentTextBytes(text);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    // Only the open tab's input: a hidden file or hidden text is never scanned in place of what the user sees.
    mutation.mutate(mode === "paste" ? { text, file: null } : { text: "", file });
  };
  const status = mutation.isPending
    ? "Scanning…"
    : mutation.isError
      ? mutation.error instanceof ApiError
        ? mutation.error.message
        : "The request failed."
      : mutation.isSuccess
        ? "Scan finished."
        : "";

  return (
    <div className="space-y-6">
      <Card title="Scan an email">
        <form onSubmit={submit} className="space-y-3">
          <Toggle
            label="Input"
            value={mode}
            onChange={setMode}
            options={[
              { value: "paste", label: "Paste" },
              { value: "upload", label: "Upload" },
            ]}
          />
          {mode === "paste" ? (
            <div>
              <label htmlFor="scan-text" className="mb-1 block text-sm font-medium text-slate-800">
                Raw email with headers, or only its text
              </label>
              <textarea
                id="scan-text"
                value={text}
                onChange={(event) => setText(event.target.value)}
                rows={10}
                spellCheck={false}
                className="w-full rounded-md border border-slate-300 p-2 font-mono text-xs focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-600"
              />
              <p className={`text-xs ${textBytes > MAX_TEXT_BYTES ? "text-red-700" : "text-slate-500"}`}>
                {textBytes.toLocaleString("en")} of {MAX_TEXT_BYTES.toLocaleString("en")} bytes
                {textBytes > MAX_TEXT_BYTES ? ": too long, the server will refuse it" : ""}
              </p>
            </div>
          ) : (
            <div className="space-y-2">
              <FileDrop key={pickerKey} file={file} onFile={setFile} accept=".eml,.txt,message/rfc822" />
              {file && file.size >= MAX_FILE_BYTES ? (
                <p className="text-xs text-red-700">The file is larger than 1024 KB: the server will refuse it.</p>
              ) : file && file.size >= FILE_WARNING_BYTES ? (
                <p className="text-xs text-red-700">The file is near the 1 MiB request limit: the server may refuse it.</p>
              ) : null}
              {file ? (
                <Button
                  kind="secondary"
                  onClick={() => {
                    setFile(null);
                    setPickerKey((key) => key + 1);
                  }}
                >
                  Clear file
                </Button>
              ) : null}
            </div>
          )}
          <p className="text-xs text-slate-600">Only the open tab is scanned: Paste sends the text, Upload sends the file.</p>
          <div className="flex items-center gap-3">
            <Button type="submit" disabled={mutation.isPending}>
              Scan
            </Button>
            <p role="status" aria-live="polite" className={`text-sm ${mutation.isError ? "text-red-700" : "text-slate-600"}`}>
              {status}
            </p>
          </div>
        </form>
      </Card>
      {mutation.data ? <ResultView result={mutation.data} /> : null}
    </div>
  );
}

export function ResultView({ result }: { result: ScanResult }) {
  const top = highlighted(result.indicators);
  return (
    <Card title="Result">
      <div className="space-y-4">
        <div className="flex flex-wrap items-center gap-4">
          <VerdictBadge verdict={result.verdict} large />
          <span className="text-sm text-slate-700">
            Score <span className="font-semibold tabular-nums">{result.score}</span> of 100
          </span>
          <ScoreBar score={result.score} />
          {result.cached ? <Chip>from cache</Chip> : null}
          {result.input_type === "body_only" ? <Chip>body only</Chip> : null}
        </div>
        <OutageBanner result={result} />
        <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
          <dt className="text-slate-600">Sender domain</dt>
          <dd className="font-mono">
            {result.sender_domain
              ? defangDomain(result.sender_domain)
              : result.input_type === "body_only"
                ? "(none: body only)"
                : "(none)"}
          </dd>
          <dt className="text-slate-600">SHA-256</dt>
          <dd className="flex items-center gap-2">
            <span className="break-all font-mono text-xs">{result.email_sha256}</span>
            {canCopy() ? <CopyButton value={result.email_sha256} /> : null}
          </dd>
        </dl>
        {top.length ? (
          <div>
            <h3 className="mb-2 text-sm font-semibold text-slate-900">Highlighted signals</h3>
            <ul className="space-y-1 text-sm">
              {top.map((indicator) => (
                <li key={indicator.id} className="flex items-center gap-2">
                  <Chip muted={indicator.weight === 0}>{indicator.id}</Chip>
                  <span className="text-slate-700">{indicator.reason}</span>
                </li>
              ))}
            </ul>
          </div>
        ) : (
          <p className="text-sm text-slate-600">No indicators found.</p>
        )}
        {byCategory(result.indicators).map(([category, indicators]) => (
          <div key={category}>
            <h3 className="mb-1 text-sm font-semibold capitalize text-slate-900">{category}</h3>
            <table className="w-full text-sm">
              <thead className="sr-only">
                <tr>
                  <th>Signal</th>
                  <th>Weight</th>
                  <th>Reason and evidence</th>
                </tr>
              </thead>
              <tbody>
                {indicators.map((indicator) => (
                  <tr key={indicator.id} className={`border-t border-slate-100 align-top ${indicator.weight === 0 ? "text-slate-500" : ""}`}>
                    <td className="w-56 py-1.5 pr-2 font-mono text-xs">{indicator.id}</td>
                    <td className="w-36 py-1.5 pr-2">
                      {indicator.weight === 0 ? (
                        <span className="text-xs uppercase tracking-wide">info</span>
                      ) : (
                        <span className="flex items-center gap-2 tabular-nums">
                          <WeightBar weight={indicator.weight} />
                          {indicator.weight}
                        </span>
                      )}
                    </td>
                    <td className="py-1.5">
                      <p>{indicator.reason}</p>
                      {indicator.evidence.map((item, n) => (
                        <pre key={n} className="mt-0.5 whitespace-pre-wrap break-all font-mono text-xs text-slate-600">
                          {item}
                        </pre>
                      ))}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ))}
        {result.notes.length ? (
          <div>
            <h3 className="mb-1 text-sm font-semibold text-slate-900">Notes</h3>
            <ul className="list-disc pl-5 text-sm text-slate-700">
              {result.notes.map((note, n) => (
                <li key={n}>{note}</li>
              ))}
            </ul>
          </div>
        ) : null}
      </div>
    </Card>
  );
}

/** Driven by history_status, raised_from and raise_reason: never by reading the notes. */
export function OutageBanner({ result }: { result: ScanResult }) {
  if (result.history_status !== "unavailable") {
    return null;
  }
  return (
    <Banner>
      The scan history is unavailable, so earlier flags on this sender couldn&apos;t be checked.
      {result.raised_from
        ? ` The verdict was raised from ${verdictLabel(result.raised_from).toLowerCase()} as a precaution (${result.raise_reason ?? "history unavailable"}).`
        : ""}
    </Banner>
  );
}

/** The Clipboard API exists only in secure contexts (HTTPS or localhost): elsewhere there is no Copy button. */
function canCopy(): boolean {
  return "clipboard" in navigator;
}

function CopyButton({ value }: { value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className="rounded border border-slate-300 px-2 py-0.5 text-xs hover:bg-slate-100 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-600"
      onClick={() => {
        navigator.clipboard.writeText(value).then(
          () => setCopied(true),
          () => setCopied(false),
        );
      }}
    >
      {copied ? "Copied" : "Copy"}
    </button>
  );
}
