import { QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";

import { Layout, newQueryClient } from "../App";
import type { HistoryItem, ScanResult } from "../api/types";

const fixtures = import.meta.glob<unknown>("../api/fixtures/*.json", { import: "default", eager: true });
const SPOOFED = fixtures["../api/fixtures/scan_phishing_spoofed_bank.json"] as ScanResult;
const HISTORY = fixtures["../api/fixtures/history.json"] as { scans: HistoryItem[] };
const VERSION = fixtures["../api/fixtures/version.json"];

/** The path a fetch call was made with (the client always passes a string). */
function urlOf(input: string | URL | Request): string {
  return typeof input === "string" ? input : input instanceof URL ? input.pathname + input.search : input.url;
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

/** A fetch that answers by path: the scan result, the history and the version. */
function api({ scanAnswer = json(SPOOFED), historyAnswer = json(HISTORY) }: { scanAnswer?: Response; historyAnswer?: Response } = {}) {
  const fetchMock = vi.fn<typeof fetch>((input) => {
    const path = urlOf(input);
    if (path.startsWith("/api/scan")) {
      return Promise.resolve(scanAnswer.clone());
    }
    if (path.startsWith("/api/history")) {
      return Promise.resolve(historyAnswer.clone());
    }
    return Promise.resolve(json(VERSION));
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}

function show(path: string) {
  return render(
    <QueryClientProvider client={newQueryClient()}>
      <MemoryRouter initialEntries={[path]}>
        <Layout />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

async function scanPasted(text: string) {
  fireEvent.change(screen.getByLabelText(/Raw email/), { target: { value: text } });
  fireEvent.click(screen.getByRole("button", { name: "Scan" }));
  await screen.findByText("Result");
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("the scan page", () => {
  it("shows the verdict, the score, the signals and the version", async () => {
    api();
    show("/");
    await scanPasted("From: a@example.com\n\nhello");
    const result = screen.getByText("Result").closest("section") as HTMLElement;
    expect(within(result).getByText("Phishing")).toBeTruthy();
    expect(within(result).getByRole("img", { name: `Score ${SPOOFED.score} of 100` })).toBeTruthy();
    expect(within(result).getByText("Highlighted signals")).toBeTruthy();
    expect(screen.getByRole("status").textContent).toBe("Scan finished.");
    expect(await screen.findByText(/rules f4601aef8d98/)).toBeTruthy();
  });

  it("shows the outage banner from history_status and raised_from, not from the notes", async () => {
    api({
      scanAnswer: json({ ...SPOOFED, verdict: "suspicious", history_status: "unavailable", raised_from: "likely_legitimate",
        raise_reason: "history unavailable", notes: [] }),
    });
    show("/");
    await scanPasted("Please reply within 24 hours.");
    const banner = screen.getByRole("alert");
    expect(banner.textContent).toContain("The scan history is unavailable");
    expect(banner.textContent).toContain("raised from likely legitimate as a precaution (history unavailable)");
  });

  it("shows no banner when the history was read", async () => {
    api();
    show("/");
    await scanPasted("hello");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("shows the server's error message", async () => {
    api({ scanAnswer: json({ error: "pasted text is larger than 500 KB" }, 413) });
    show("/");
    fireEvent.change(screen.getByLabelText(/Raw email/), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Scan" }));
    await waitFor(() => expect(screen.getByRole("status").textContent).toBe("pasted text is larger than 500 KB"));
  });

  it("sends a chosen file, says it wins over text, and clears it", async () => {
    const fetchMock = api();
    show("/");
    fireEvent.click(screen.getByRole("tab", { name: "Upload" }));
    const file = new File(["From: a@example.com\r\n\r\nhi"], "mail.eml", { type: "message/rfc822" });
    fireEvent.change(screen.getByLabelText("Choose an email file"), { target: { files: [file] } });
    expect(screen.getByText("mail.eml")).toBeTruthy();
    expect(screen.getByText(/the file is scanned and the pasted text is ignored/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Scan" }));
    await screen.findByText("Result");
    const body = fetchMock.mock.calls.find(([input]) => urlOf(input) === "/api/scan")?.[1]?.body as FormData;
    expect((body.get("email") as File).name).toBe("mail.eml");
    fireEvent.click(screen.getByRole("button", { name: "Clear file" }));
    expect(screen.queryByText("mail.eml")).toBeNull();
  });

  it("warns before sending text the server would refuse", () => {
    api();
    show("/");
    fireEvent.change(screen.getByLabelText(/Raw email/), { target: { value: "y".repeat(500_001) } });
    expect(screen.getByText(/too long, the server will refuse it/)).toBeTruthy();
  });

  it("never turns evidence into markup or links", async () => {
    const hostile = {
      ...SPOOFED,
      sender_domain: "evil.example",
      indicators: [{ id: "links.ip_host", category: "links", weight: 30, reason: "<b>bold</b>",
        evidence: ['<img src=x onerror="alert(1)">', "hxxp://evil[.]example/login", "<a href=\"http://x\">x</a>"] }],
      notes: ["<script>alert(1)</script>"],
    };
    api({ scanAnswer: json(hostile) });
    const { container } = show("/");
    await scanPasted("hello");
    expect(container.querySelector("img")).toBeNull();
    expect(container.querySelector("script")).toBeNull();
    expect(container.querySelector("b")).toBeNull();
    expect([...container.querySelectorAll("a")].filter((a) => !a.getAttribute("href")?.startsWith("/"))).toHaveLength(0);
    expect(screen.getByText('<img src=x onerror="alert(1)">')).toBeTruthy();
    expect(screen.getByText("evil[.]example")).toBeTruthy();
  });
});

describe("the history page", () => {
  it("lists the latest scans and filters them in the browser", async () => {
    api();
    show("/history");
    await screen.findByText(/History: the latest 100 scans/);
    await screen.findByText(`${HISTORY.scans.length} of ${HISTORY.scans.length} scans shown`);
    fireEvent.change(screen.getByLabelText("Verdict"), { target: { value: "phishing" } });
    const phishing = HISTORY.scans.filter((row) => row.verdict === "phishing").length;
    expect(screen.getByRole("status").textContent).toBe(`${phishing} of ${HISTORY.scans.length} scans shown`);
    fireEvent.change(screen.getByLabelText("Domain contains"), { target: { value: "no-such-domain" } });
    expect(screen.getByText("No scans match.")).toBeTruthy();
  });

  it("says the history is unavailable on 503", async () => {
    api({ historyAnswer: json({ error: "the scan history is unavailable" }, 503) });
    show("/history");
    expect((await screen.findByRole("alert")).textContent).toContain("The scan history is unavailable right now");
  });
});

describe("the dashboard", () => {
  it("says what it is computed from and shows the counts", async () => {
    api();
    show("/dashboard");
    expect(await screen.findByText(/Computed in your browser from the latest 100 scans/)).toBeTruthy();
    const verdicts = await screen.findByRole("table", { name: "Verdicts" });
    const phishing = HISTORY.scans.filter((row) => row.verdict === "phishing").length;
    expect(within(verdicts).getByText(String(phishing))).toBeTruthy();
    expect(screen.getByRole("table", { name: "Top signals" })).toBeTruthy();
  });
});
