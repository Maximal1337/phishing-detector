// About ten hand-written components on Tailwind classes: no component or chart library to keep up to date. Bars are
// SVG with width attributes, never style attributes, so CSP "default-src 'self'" holds (no inline styles at all).
// Every server value is rendered as a text node.

import { useId, useState, type DragEvent, type ReactNode } from "react";

import type { Verdict } from "../api/types";
import { verdictLabel } from "../lib/format";

/** `label` is what a screen reader says instead of the text, for one of many buttons with the same text. */
export function Button({ children, label, kind = "primary", type = "button", disabled, onClick }: {
  children: ReactNode;
  label?: string;
  kind?: "primary" | "secondary";
  type?: "button" | "submit";
  disabled?: boolean;
  onClick?: () => void;
}) {
  const look =
    kind === "primary"
      ? "bg-slate-900 text-white hover:bg-slate-700 disabled:bg-slate-400"
      : "border border-slate-300 bg-white text-slate-800 hover:bg-slate-100 disabled:text-slate-400";
  return (
    <button
      type={type}
      aria-label={label}
      disabled={disabled}
      onClick={onClick}
      className={`rounded-md px-4 py-2 text-sm font-medium focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-600 ${look}`}
    >
      {children}
    </button>
  );
}

export function Card({ title, children }: { title?: string; children: ReactNode }) {
  return (
    <section className="rounded-lg border border-slate-200 bg-white p-5 shadow-sm">
      {title ? <h2 className="mb-3 text-base font-semibold text-slate-900">{title}</h2> : null}
      {children}
    </section>
  );
}

const VERDICT_LOOK: Record<Verdict, { classes: string; icon: string }> = {
  phishing: { classes: "bg-red-100 text-red-900 ring-red-300", icon: "✖" },
  suspicious: { classes: "bg-amber-100 text-amber-900 ring-amber-300", icon: "!" },
  likely_legitimate: { classes: "bg-emerald-100 text-emerald-900 ring-emerald-300", icon: "✓" },
};

/** Colour, an icon and the text: the verdict never depends on colour alone. */
export function VerdictBadge({ verdict, large = false }: { verdict: Verdict; large?: boolean }) {
  const look = VERDICT_LOOK[verdict];
  return (
    <span className={`inline-flex items-center gap-1.5 rounded-full font-semibold ring-1 ${look.classes} ${large ? "px-3 py-1 text-base" : "px-2 py-0.5 text-xs"}`}>
      <span aria-hidden="true">{look.icon}</span>
      {verdictLabel(verdict)}
    </span>
  );
}

export function Chip({ children, muted = false }: { children: ReactNode; muted?: boolean }) {
  return (
    <span className={`inline-block rounded px-1.5 py-0.5 font-mono text-xs ${muted ? "bg-slate-50 text-slate-500" : "bg-slate-100 text-slate-700"}`}>
      {children}
    </span>
  );
}

export function Banner({ children, tone = "amber" }: { children: ReactNode; tone?: "amber" | "red" }) {
  const look = tone === "amber" ? "border-amber-300 bg-amber-50 text-amber-950" : "border-red-300 bg-red-50 text-red-900";
  return (
    <div role="alert" className={`rounded-md border px-4 py-3 text-sm ${look}`}>
      {children}
    </div>
  );
}

/** One line of text or a password, under its label; `hint` is read out with it. */
export function Field({ label, value, onChange, type = "text", autoComplete, hint, autoFocus = false, readOnly }: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  type?: "text" | "password";
  autoComplete: "username" | "current-password" | "new-password" | "off";
  hint?: string;
  autoFocus?: boolean;
  readOnly?: boolean;
}) {
  const id = useId();
  return (
    <div>
      <label htmlFor={id} className="mb-1 block text-sm font-medium text-slate-800">{label}</label>
      <input
        id={id}
        type={type}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        autoComplete={autoComplete}
        autoCapitalize="none"
        spellCheck={false}
        autoFocus={autoFocus}
        readOnly={readOnly}
        required
        aria-describedby={hint ? `${id}-hint` : undefined}
        className="w-full rounded-md border border-slate-300 px-2 py-1.5 text-sm focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-600"
      />
      {hint ? <p id={`${id}-hint`} className="mt-1 text-xs text-slate-600">{hint}</p> : null}
    </div>
  );
}

/** One of a few words; `empty` is the text for no choice yet. */
export function Select<T extends string>({ label, value, options, onChange, empty, disabled }: {
  label: string;
  value: T | null;
  options: readonly T[];
  onChange: (value: T) => void;
  empty?: string;
  disabled?: boolean;
}) {
  return (
    <select
      aria-label={label}
        disabled={disabled}
      value={value ?? ""}
      onChange={(event) => onChange(event.target.value as T)}
      className="rounded-md border border-slate-300 px-2 py-1.5 text-sm"
    >
      {value === null ? <option value="" disabled>{empty}</option> : null}
      {options.map((option) => (
        <option key={option} value={option}>{option}</option>
      ))}
    </select>
  );
}

/** Copies a text. The Clipboard API exists only in secure contexts (HTTPS or localhost): elsewhere there is no button. */
export function CopyButton({ value, autoFocus = false }: { value: string; autoFocus?: boolean }) {
  const [label, setLabel] = useState("Copy");
  if (!("clipboard" in navigator)) {
    return null;
  }
  return (
    <button
      type="button"
      autoFocus={autoFocus}
      className="rounded border border-slate-300 px-2 py-0.5 text-xs hover:bg-slate-100 focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-600"
      onClick={() => {
        navigator.clipboard.writeText(value).then(
          () => setLabel("Copied"),
          () => setLabel("Not copied: select it by hand"),
        );
      }}
    >
      {label}
    </button>
  );
}

/** Not shown: tells a password manager whose password the form is about, where the page doesn't ask for the name. */
export function HiddenName({ name }: { name: string }) {
  return <input type="text" autoComplete="username" value={name} readOnly hidden />;
}

/** The two fields for a new password, and what the server asks of it. */
export function NewPasswordFields({ label, chosen, again, onChosen, onAgain, autoFocus = false, readOnly }: {
  label: string;
  chosen: string;
  again: string;
  onChosen: (value: string) => void;
  onAgain: (value: string) => void;
  autoFocus?: boolean;
  readOnly?: boolean;
}) {
  return (
    <>
      <Field label={label} type="password" autoComplete="new-password" value={chosen} onChange={onChosen} autoFocus={autoFocus}
        readOnly={readOnly} hint="15 to 64 characters, not starting or ending with a space" />
      <Field label="The same password again" type="password" autoComplete="new-password" value={again} onChange={onAgain}
        readOnly={readOnly} />
    </>
  );
}

/**
 * A group of buttons where exactly one is pressed (aria-pressed): it switches what the page shows. Plain buttons, not
 * ARIA tabs, so screen readers promise nothing the keyboard doesn't do (Tab and Enter or Space).
 */
export function Toggle<T extends string>({ options, value, onChange, label }: {
  options: { value: T; label: string }[];
  value: T;
  onChange: (value: T) => void;
  label: string;
}) {
  return (
    <div role="group" aria-label={label} className="mb-3 inline-flex rounded-md border border-slate-300 bg-slate-50 p-0.5">
      {options.map((option) => (
        <button
          key={option.value}
          type="button"
          aria-pressed={option.value === value}
          onClick={() => onChange(option.value)}
          className={`rounded px-3 py-1.5 text-sm focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-600 ${option.value === value ? "bg-white font-medium text-slate-900 shadow-sm" : "text-slate-600 hover:text-slate-900"}`}
        >
          {option.label}
        </button>
      ))}
    </div>
  );
}

/** The score on a 0-100 bar, with ticks at 25 (suspicious) and 50 (phishing). */
export function ScoreBar({ score }: { score: number }) {
  const width = Math.max(0, Math.min(100, score)) * 3;
  const fill = score >= 50 ? "fill-red-600" : score >= 25 ? "fill-amber-500" : "fill-emerald-600";
  return (
    <svg width="300" height="26" viewBox="0 0 300 26" role="img" aria-label={`Score ${score} of 100`} className="max-w-full">
      <rect x="0" y="4" width="300" height="12" rx="3" className="fill-slate-200" />
      <rect x="0" y="4" width={width} height="12" rx="3" className={fill} />
      {[25, 50].map((tick) => (
        <g key={tick}>
          <line x1={tick * 3} x2={tick * 3} y1="1" y2="19" className="stroke-slate-600" strokeWidth="1" />
          <text x={tick * 3} y="26" textAnchor="middle" className="fill-slate-500 text-[8px]">{tick}</text>
        </g>
      ))}
    </svg>
  );
}

/** An indicator's weight as a small bar (the largest weight is 100 points). */
export function WeightBar({ weight }: { weight: number }) {
  return (
    <svg width="80" height="8" viewBox="0 0 80 8" aria-hidden="true">
      <rect x="0" y="0" width="80" height="8" rx="2" className="fill-slate-200" />
      <rect x="0" y="0" width={Math.max(0, Math.min(100, weight)) * 0.8} height="8" rx="2" className="fill-slate-700" />
    </svg>
  );
}

/** Horizontal bars for counts: one row per label. */
export function BarList({ rows, label }: { rows: { label: string; count: number }[]; label: string }) {
  const most = Math.max(1, ...rows.map((row) => row.count));
  return (
    <table className="w-full text-sm" aria-label={label}>
      <tbody>
        {rows.map((row) => (
          <tr key={row.label}>
            <th scope="row" className="w-40 py-0.5 pr-2 text-left font-mono text-xs font-normal text-slate-700">{row.label}</th>
            <td className="py-0.5">
              <svg width="200" height="12" viewBox="0 0 200 12" aria-hidden="true" className="max-w-full">
                <rect x="0" y="1" width={(row.count / most) * 200} height="10" rx="2" className="fill-sky-700" />
              </svg>
            </td>
            <td className="w-12 py-0.5 text-right tabular-nums text-slate-800">{row.count}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

/**
 * A file picker that also takes a dropped file. The real input is visually hidden, so the drop zone shows the focus
 * ring when the input has keyboard focus (has-[:focus-visible]; a mouse click shows none).
 */
export function FileDrop({ file, onFile, accept }: { file: File | null; onFile: (file: File | null) => void; accept: string }) {
  const id = useId();
  const [over, setOver] = useState(false);
  const drop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault();
    setOver(false);
    onFile(event.dataTransfer.files[0] ?? null);
  };
  return (
    <div
      onDragOver={(event) => {
        event.preventDefault();
        setOver(true);
      }}
      onDragLeave={() => setOver(false)}
      onDrop={drop}
      className={`rounded-md border-2 border-dashed p-6 text-center text-sm has-[:focus-visible]:ring-2 has-[:focus-visible]:ring-sky-600 ${over ? "border-sky-600 bg-sky-50" : "border-slate-300 bg-slate-50"}`}
    >
      <label htmlFor={id} className="cursor-pointer font-medium text-sky-800 underline">
        Choose an email file
      </label>
      <span className="text-slate-600"> or drop it here (.eml, .txt)</span>
      <input
        id={id}
        type="file"
        accept={accept}
        className="sr-only"
        onChange={(event) => onFile(event.target.files?.[0] ?? null)}
      />
      {file ? (
        <p className="mt-3 text-slate-800">
          Selected: <span className="font-mono">{file.name}</span> ({file.size.toLocaleString("en")} bytes)
        </p>
      ) : null}
    </div>
  );
}
