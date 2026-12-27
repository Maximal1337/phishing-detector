import { QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";

import { Layout, newQueryClient } from "../App";
import type { HistoryItem, Person, ScanResult } from "../api/types";

const fixtures = import.meta.glob<unknown>("../api/fixtures/*.json", { import: "default", eager: true });
const SPOOFED = fixtures["../api/fixtures/scan_phishing_spoofed_bank.json"] as ScanResult;
const BODY_ONLY = fixtures["../api/fixtures/scan_plain_legit.json"] as ScanResult;
const HISTORY = fixtures["../api/fixtures/history.json"] as { scans: HistoryItem[] };
const VERSION = fixtures["../api/fixtures/version.json"];

const ANNA: Person = { id: "0", login: "anna", organisation: "acme", role: "admin" }; // who sees every link there is

// The only links the UI has: its own navigation.
const NAV_PATHS = ["/", "/history", "/dashboard", "/accounts", "/password"];
// The note the detector adds when the history store fails (phishing_detector/scoring.py HISTORY_UNAVAILABLE_NOTE).
const OUTAGE_NOTE = "The scan history is unavailable: earlier flags on this sender could not be checked.";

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

/** The form the scan page posted. */
function sentForm(fetchMock: ReturnType<typeof api>): FormData {
  return fetchMock.mock.calls.find(([input]) => urlOf(input) === "/api/scan")?.[1]?.body as FormData;
}

function show(path: string, person = ANNA) {
  return render(
    <QueryClientProvider client={newQueryClient()}>
      <MemoryRouter initialEntries={[path]}>
        <Layout person={person} become={() => {}} />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

function mail(): File {
  return new File(["From: a@example.com\r\n\r\nhi"], "mail.eml", { type: "message/rfc822" });
}

function chooseFile(file: File) {
  fireEvent.change(screen.getByLabelText("Choose an email file"), { target: { files: [file] } });
}

async function scanPasted(text: string) {
  fireEvent.change(screen.getByLabelText(/Raw email/), { target: { value: text } });
  fireEvent.click(screen.getByRole("button", { name: "Scan" }));
  await screen.findByText("Result");
}

/** No markup from data: no element a hostile string could create, and no link except the navigation. */
function expectNoMarkup(container: HTMLElement) {
  expect(container.querySelector("img, script, b, i, iframe, object, embed")).toBeNull();
  expect([...container.querySelectorAll("a")].map((a) => a.getAttribute("href")).filter((href) => !NAV_PATHS.includes(href ?? ""))).toEqual([]);
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("the scan page", () => {
  it.each(["History", "Dashboard"])("refreshes %s when the scan finishes during its first load", async (page) => {
    let finishScan!: (response: Response) => void;
    let finishFirstRead!: (response: Response) => void;
    let reads = 0;
    vi.stubGlobal("fetch", vi.fn<typeof fetch>(async (input) => {
      const path = urlOf(input);
      if (path === "/api/scan") {
        return new Promise<Response>((resolve) => { finishScan = resolve; });
      }
      if (path.startsWith("/api/history")) {
        if (++reads === 1) {
          return new Promise<Response>((resolve) => { finishFirstRead = resolve; });
        }
        return json({ scans: HISTORY.scans.slice(0, 1) });
      }
      return json(VERSION);
    }));
    show("/");
    fireEvent.change(screen.getByLabelText(/Raw email/), { target: { value: "hello" } });
    fireEvent.click(screen.getByRole("button", { name: "Scan" }));
    await waitFor(() => expect(finishScan).toBeDefined());
    fireEvent.click(screen.getByRole("link", { name: page }));
    await waitFor(() => expect(reads).toBe(1));

    finishScan(json(BODY_ONLY));
    await waitFor(() => expect(reads).toBe(2));
    finishFirstRead(json({ scans: [] }));
    expect(await screen.findByText(page === "History" ? "1 of 1 scans shown" : /\(1 loaded\)/)).toBeTruthy();
  });

  it("keeps a late response with the email that was submitted", async () => {
    api();
    show("/");
    const input = screen.getByLabelText(/Raw email/);
    fireEvent.change(input, { target: { value: "first" } });
    fireEvent.click(screen.getByRole("button", { name: "Scan" }));
    fireEvent.change(input, { target: { value: "second" } });
    await waitFor(() => expect(screen.getByRole("button", { name: "Scan" }).hasAttribute("disabled")).toBe(false));
    expect(screen.queryByText("Result")).toBeNull();
    fireEvent.change(input, { target: { value: "first" } });
    expect(await screen.findByText("Result")).toBeTruthy();
  });

  it("hides the previous verdict when the pasted email changes", async () => {
    api();
    show("/");
    await scanPasted("first");
    fireEvent.change(screen.getByLabelText(/Raw email/), { target: { value: "second" } });
    expect(screen.queryByText("Result")).toBeNull();
    expect(screen.getByRole("status").textContent).toBe("");
  });

  it("shows the verdict, the score, the signals and the version", async () => {
    api();
    show("/");
    await scanPasted("From: a@example.com\n\nhello");
    const result = screen.getByText("Result").closest("section") as HTMLElement;
    expect(within(result).getByText("Phishing")).toBeTruthy();
    expect(within(result).getByRole("img", { name: `Score ${SPOOFED.score} of 100` })).toBeTruthy();
    expect(within(result).getByText("Highlighted signals")).toBeTruthy();
    expect(screen.getByRole("status").textContent).toBe("Scan finished.");
    expect(await screen.findByText(/rules a39288cb01ce/)).toBeTruthy();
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

  it("shows no banner when the history was read, even if a note mentions an outage", async () => {
    api({ scanAnswer: json({ ...SPOOFED, history_status: "ok", notes: [OUTAGE_NOTE] }) });
    show("/");
    await scanPasted("hello");
    expect(screen.getByText(OUTAGE_NOTE)).toBeTruthy();
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it.each([
    ["an email whose From has no domain", { ...SPOOFED, sender_domain: null }, "(none)"],
    ["a body-only scan", BODY_ONLY, "(none: body only)"],
  ])("says why %s has no sender domain", async (_, answer, shown) => {
    api({ scanAnswer: json(answer) });
    show("/");
    await scanPasted("hello");
    expect(screen.getByText("Sender domain").nextElementSibling?.textContent).toBe(shown);
  });

  it.each([
    [413, "pasted text is larger than 500 KB"],
    [429, "too many scans at once; wait for one to finish"],
  ])("shows the server's error message (%i)", async (status, message) => {
    api({ scanAnswer: json({ error: message }, status) });
    show("/");
    fireEvent.change(screen.getByLabelText(/Raw email/), { target: { value: "x" } });
    fireEvent.click(screen.getByRole("button", { name: "Scan" }));
    await waitFor(() => expect(screen.getByRole("status").textContent).toBe(message));
  });

  it("sends a chosen file from Upload, says only the open tab is scanned, and clears it", async () => {
    const fetchMock = api();
    show("/");
    const upload = screen.getByRole("button", { name: "Upload" });
    expect(upload.getAttribute("aria-pressed")).toBe("false");
    fireEvent.click(upload);
    expect(upload.getAttribute("aria-pressed")).toBe("true");
    expect(screen.getByRole("button", { name: "Paste" }).getAttribute("aria-pressed")).toBe("false");
    chooseFile(mail());
    expect(screen.getByText("mail.eml")).toBeTruthy();
    expect(screen.queryByText(/request limit/)).toBeNull();
    expect(screen.getByText(/Only the open tab is scanned/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Scan" }));
    await screen.findByText("Result");
    expect((sentForm(fetchMock).get("email") as File).name).toBe("mail.eml");
    fireEvent.click(screen.getByRole("button", { name: "Clear file" }));
    expect(screen.queryByText("mail.eml")).toBeNull();
    expect(screen.queryByText("Result")).toBeNull();
  });

  it("scans only the open tab: a file chosen in Upload isn't sent from Paste", async () => {
    const fetchMock = api();
    show("/");
    fireEvent.click(screen.getByRole("button", { name: "Upload" }));
    chooseFile(mail());
    fireEvent.click(screen.getByRole("button", { name: "Paste" }));
    await scanPasted("hello");
    const form = sentForm(fetchMock);
    expect(form.get("email")).toBeNull();
    expect(form.get("text")).toBe("hello");
  });

  it("scans only the open tab: text typed in Paste isn't sent from Upload", async () => {
    const fetchMock = api();
    show("/");
    fireEvent.change(screen.getByLabelText(/Raw email/), { target: { value: "hello" } });
    fireEvent.click(screen.getByRole("button", { name: "Upload" }));
    chooseFile(mail());
    fireEvent.click(screen.getByRole("button", { name: "Scan" }));
    await screen.findByText("Result");
    const form = sentForm(fetchMock);
    expect(form.get("text")).toBe("");
    expect((form.get("email") as File).name).toBe("mail.eml");
    fireEvent.click(screen.getByRole("button", { name: "Paste" }));
    expect(screen.getByLabelText<HTMLTextAreaElement>(/Raw email/).value).toBe("hello"); // kept for later
    expect(screen.queryByText("Result")).toBeNull();
  });

  it("warns before sending text the server would refuse", () => {
    api();
    show("/");
    fireEvent.change(screen.getByLabelText(/Raw email/), { target: { value: "y".repeat(500_001) } });
    expect(screen.getByText(/too long, the server will refuse it/)).toBeTruthy();
  });

  it("counts line breaks as the browser sends them (CRLF)", () => {
    api();
    show("/");
    fireEvent.change(screen.getByLabelText(/Raw email/), { target: { value: "y".repeat(499_997) + "\n\n" } });
    expect(screen.getByText(/^500,001 of 500,000 bytes: too long/)).toBeTruthy();
  });

  it("warns about a file near the 1 MiB request limit", () => {
    api();
    show("/");
    fireEvent.click(screen.getByRole("button", { name: "Upload" }));
    chooseFile(new File(["x".repeat(1024 * 1024 - 1024)], "big.eml"));
    expect(screen.getByText(/near the 1 MiB request limit: the server may refuse it/)).toBeTruthy();
  });

  it("says a file of 1 MiB or more will be refused", () => {
    api();
    show("/");
    fireEvent.click(screen.getByRole("button", { name: "Upload" }));
    chooseFile(new File(["x".repeat(1024 * 1024)], "huge.eml"));
    expect(screen.getByText(/larger than 1024 KB: the server will refuse it/)).toBeTruthy();
    expect(screen.queryByText(/may refuse it/)).toBeNull();
  });

  it("offers Copy only where the Clipboard API exists", async () => {
    api();
    show("/");
    await scanPasted("hello");
    expect(screen.queryByRole("button", { name: "Copy" })).toBeNull(); // jsdom has none, like plain HTTP
  });

  it("copies the SHA-256", async () => {
    const writeText = vi.fn<(text: string) => Promise<void>>(() => Promise.resolve());
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    try {
      api();
      show("/");
      await scanPasted("hello");
      fireEvent.click(screen.getByRole("button", { name: "Copy" }));
      expect(await screen.findByRole("button", { name: "Copied" })).toBeTruthy();
      expect(writeText).toHaveBeenCalledWith(SPOOFED.email_sha256);
    } finally {
      Reflect.deleteProperty(navigator, "clipboard");
    }
  });

  it("never turns server data into markup or links", async () => {
    const hostile: ScanResult = {
      ...SPOOFED,
      verdict: "phishing",
      sender_domain: '<img src=x onerror="alert(1)">.evil.example',
      history_status: "unavailable",
      raised_from: "suspicious",
      raise_reason: '<a href="javascript:alert(1)">history</a>',
      indicators: [{ id: "<i>links</i>.ip_host", category: "links", weight: 30, reason: "<b>bold</b>",
        evidence: ['<img src=x onerror="alert(1)">', "http://evil.example/login", "javascript:alert(1)",
          '<a href="//evil.example">x</a>', "hxxp://evil[.]example/login"] }],
      notes: ["<script>alert(1)</script>"],
    };
    api({ scanAnswer: json(hostile) });
    const { container } = show("/");
    await scanPasted("hello");
    expectNoMarkup(container);
    expect(screen.getByText('<img src=x onerror="alert(1)">[.]evil[.]example')).toBeTruthy();
    expect(screen.getAllByText("<i>links</i>.ip_host").length).toBeGreaterThan(0);
    expect(screen.getByText("<b>bold</b>", { selector: "p" })).toBeTruthy();
    for (const item of ["http://evil.example/login", "javascript:alert(1)", '<a href="//evil.example">x</a>']) {
      expect(screen.getByText(item).closest("a")).toBeNull();
    }
    expect(screen.getByRole("alert").textContent).toContain('(<a href="javascript:alert(1)">history</a>)');
    expect(screen.getByText("<script>alert(1)</script>")).toBeTruthy();
  });
});

const HOSTILE_ROW: HistoryItem = {
  scanned_at: "2026-12-18T10:00:00+00:00",
  email_sha256: "a".repeat(64),
  sender_domain: '<a href="//evil.example">x</a>.example',
  verdict: "phishing",
  score: 90,
  signals: ['<img src=x onerror="alert(1)">', "javascript:alert(1)"],
  scanned_by: "<b>amy</b>",
};

describe("the history page", () => {
  it("lists the latest scans and filters them in the browser", async () => {
    api();
    show("/history");
    await screen.findByRole("heading", { name: "The latest 100 scans of acme" });
    await screen.findByText(`${HISTORY.scans.length} of ${HISTORY.scans.length} scans shown`);
    fireEvent.change(screen.getByLabelText("Verdict"), { target: { value: "phishing" } });
    const phishing = HISTORY.scans.filter((row) => row.verdict === "phishing").length;
    expect(screen.getByRole("status").textContent).toBe(`${phishing} of ${HISTORY.scans.length} scans shown`);
    fireEvent.change(screen.getByLabelText("Domain contains"), { target: { value: "no-such-domain" } });
    expect(screen.getByText("No scans match.")).toBeTruthy();
  });

  it("names who made a scan, but not to an employee, who sees only the own ones", async () => {
    api();
    const page = show("/history");
    expect(await screen.findByRole("columnheader", { name: "Scanned by" })).toBeTruthy();
    expect(screen.getAllByRole("cell", { name: "amy" }).length).toBe(HISTORY.scans.length);
    page.unmount();
    show("/history", { ...ANNA, role: "employee" });
    await screen.findByText(`${HISTORY.scans.length} of ${HISTORY.scans.length} scans shown`);
    expect(screen.getByRole("heading", { name: "Your latest 100 scans" })).toBeTruthy();
    expect(screen.queryByRole("columnheader", { name: "Scanned by" })).toBeNull();
    expect(screen.queryByRole("cell", { name: "amy" })).toBeNull();
  });

  it("says the history is unavailable on 503", async () => {
    api({ historyAnswer: json({ error: "the scan history is unavailable" }, 503) });
    show("/history");
    expect((await screen.findByRole("alert")).textContent).toContain("The scan history is unavailable right now");
  });

  it("says the server's words on any other 503", async () => {
    api({ historyAnswer: json({ error: "the sign-in service is unavailable, try again in a minute" }, 503) });
    show("/history");
    expect((await screen.findByRole("alert")).textContent).toBe("the sign-in service is unavailable, try again in a minute");
  });

  it("never turns a sender domain or a signal into markup or links", async () => {
    api({ historyAnswer: json({ scans: [HOSTILE_ROW] }) });
    const { container } = show("/history");
    await screen.findByText("1 of 1 scans shown");
    expectNoMarkup(container);
    expect(screen.getByText('<a href="//evil[.]example">x</a>[.]example')).toBeTruthy();
    expect(screen.getByText('<img src=x onerror="alert(1)">', { selector: "span" })).toBeTruthy();
    expect(screen.getByText("javascript:alert(1)", { selector: "span" }).closest("a")).toBeNull();
  });
});

describe("the dashboard", () => {
  it("says what it is computed from and shows the counts", async () => {
    api();
    show("/dashboard");
    expect(await screen.findByText(/Computed in your browser from the latest 100 scans/)).toBeTruthy();
    const verdicts = await screen.findByRole("table", { name: "Verdicts" });
    const phishing = HISTORY.scans.filter((row) => row.verdict === "phishing").length;
    const row = within(verdicts).getByRole("rowheader", { name: "Phishing" }).closest("tr") as HTMLElement;
    expect(row.lastElementChild?.textContent).toBe(String(phishing));
    const noDomain = HISTORY.scans.filter((scan) => scan.sender_domain === null).length;
    expect(screen.getByText("No sender domain").closest("section")?.textContent).toContain(`${Math.round((noDomain / HISTORY.scans.length) * 100)} %`);
    expect(screen.getByRole("table", { name: "Top signals" })).toBeTruthy();
  });

  it("never turns a signal into markup or links", async () => {
    api({ historyAnswer: json({ scans: [HOSTILE_ROW] }) });
    const { container } = show("/dashboard");
    const signals = await screen.findByRole("table", { name: "Top signals" });
    expectNoMarkup(container);
    expect(within(signals).getByRole("rowheader", { name: '<img src=x onerror="alert(1)">' })).toBeTruthy();
  });
});
