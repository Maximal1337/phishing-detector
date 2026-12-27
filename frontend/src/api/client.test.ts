import { afterEach, describe, expect, it, vi } from "vitest";

import { ApiError, history, scan, scanForm, version } from "./client";
import { isHistory, isScanResult, isUserList, isVersionInfo } from "./types";

// Responses the contract suite recorded from the Spring Boot API (scripts/contract.sh fixtures).
const fixtures = import.meta.glob<unknown>("./fixtures/*.json", { import: "default", eager: true });

function fixture(name: string): unknown {
  const value = fixtures[`./fixtures/${name}.json`];
  if (value === undefined) {
    throw new Error(`no fixture ${name}`);
  }
  return value;
}

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("the recorded API responses", () => {
  it.each([-1, 101, 1.5, Infinity])("rejects invalid score %s in scans and history", (score) => {
    const result = fixture("scan_plain_legit") as Record<string, unknown>;
    const history = fixture("history") as { scans: Record<string, unknown>[] };
    expect(isScanResult({ ...result, score })).toBe(false);
    expect(isHistory({ scans: [{ ...history.scans[0], score }] })).toBe(false);
  });

  it("are all here", () => {
    expect(Object.keys(fixtures).length).toBeGreaterThanOrEqual(18);
  });

  it.each(Object.keys(fixtures).filter((name) => name.includes("/scan_")))("%s is a ScanResult", (name) => {
    expect(isScanResult(fixtures[name])).toBe(true);
  });

  it("history, users and version match their types", () => {
    expect(isHistory(fixture("history"))).toBe(true);
    expect(isUserList(fixture("users"))).toBe(true);
    expect(isVersionInfo(fixture("version"))).toBe(true);
  });

  it("a result with a missing field is refused", () => {
    const broken = { ...(fixture("scan_phishing_spoofed_bank") as Record<string, unknown>) };
    delete broken.verdict;
    expect(isScanResult(broken)).toBe(false);
  });
});

describe("the scan form", () => {
  it("always sends the text field and sends a file only when it has bytes", () => {
    const empty = scanForm("hello", new File([], "empty.eml"));
    expect(empty.get("email")).toBeNull();
    expect(empty.get("text")).toBe("hello");
    const withFile = scanForm("", new File(["From: a@example.com\r\n\r\nhi"], "mail.eml"));
    expect(withFile.get("email")).toBeInstanceOf(File);
    expect((withFile.get("email") as File).name).toBe("mail.eml");
    expect(scanForm("x", null).get("email")).toBeNull();
  });
});

describe("the client", () => {
  it.each([200, 401])("keeps the deadline and HTTP status if a %s response stalls after headers", async (status) => {
    vi.useFakeTimers();
    vi.stubGlobal("fetch", vi.fn<typeof fetch>((_, init) => {
      const response = json({}, status);
      vi.spyOn(response, "json").mockImplementation(() => new Promise((_, reject) => {
        init?.signal?.addEventListener("abort", () => reject(new Error("aborted")));
      }));
      return Promise.resolve(response);
    }));
    const result = expect(history()).rejects.toMatchObject({ status, message: "The request timed out." });
    await vi.advanceTimersByTimeAsync(120_000);
    await result;
  });

  it("posts multipart with a request id and returns the result", async () => {
    const fetchMock = vi.fn<typeof fetch>(() => Promise.resolve(json(fixture("scan_phishing_spoofed_bank"))));
    vi.stubGlobal("fetch", fetchMock);
    const result = await scan("hello", null);
    expect(result.verdict).toBe("phishing");
    const [path, init] = fetchMock.mock.calls[0] ?? [];
    expect(path).toBe("/api/scan");
    expect(init?.method).toBe("POST");
    expect(init?.body).toBeInstanceOf(FormData);
    expect(init?.credentials).toBe("same-origin");
    expect((init?.headers as Record<string, string>)["X-Request-Id"]).toMatch(/^[0-9a-f]{32}$/);
  });

  it("still posts where crypto.randomUUID is missing (plain HTTP from another host)", async () => {
    const real = globalThis.crypto;
    vi.stubGlobal("crypto", { getRandomValues: real.getRandomValues.bind(real) });
    const fetchMock = vi.fn<typeof fetch>(() => Promise.resolve(json(fixture("scan_phishing_spoofed_bank"))));
    vi.stubGlobal("fetch", fetchMock);
    expect((await scan("hello", null)).verdict).toBe("phishing");
    expect((fetchMock.mock.calls[0]?.[1]?.headers as Record<string, string>)["X-Request-Id"]).toMatch(/^[0-9a-f]{32}$/);
  });

  it("shows the server's error message, else Error <status>, else a plain failure, as the old UI did", async () => {
    vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(json({ error: "upload is larger than 1024 KB" }, 413))));
    await expect(scan("x", null)).rejects.toEqual(new ApiError(413, "upload is larger than 1024 KB"));
    vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(json({ status: "down" }, 500))));
    await expect(history()).rejects.toMatchObject({ status: 500, message: "Error 500" });
    // A body that isn't JSON, such as a proxy's HTML error page.
    vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(new Response("<html>bad gateway</html>", { status: 502 }))));
    await expect(history()).rejects.toMatchObject({ status: 502, message: "The request failed." });
    vi.stubGlobal("fetch", vi.fn(() => Promise.reject(new TypeError("network"))));
    await expect(version()).rejects.toMatchObject({ status: 0, message: "The request failed." });
  });

  it("refuses an answer of the wrong shape", async () => {
    vi.stubGlobal("fetch", vi.fn(() => Promise.resolve(json({ verdict: "phishing" }))));
    await expect(scan("x", null)).rejects.toBeInstanceOf(ApiError);
  });

  it("asks for the latest 100 scans", async () => {
    const fetchMock = vi.fn<typeof fetch>(() => Promise.resolve(json(fixture("history"))));
    vi.stubGlobal("fetch", fetchMock);
    expect((await history()).length).toBeGreaterThan(0);
    expect(fetchMock.mock.calls[0]?.[0]).toBe("/api/history?limit=100");
  });
});
