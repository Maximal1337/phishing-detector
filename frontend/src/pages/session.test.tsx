// Signing in and out as the page sees it: the start, the first password, the own password, and that nothing of one
// person is left for the next.
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";

import { Visits } from "../App";
import type { HistoryItem, Role } from "../api/types";

const fixtures = import.meta.glob<unknown>("../api/fixtures/*.json", { import: "default", eager: true });
const ROW = (fixtures["../api/fixtures/history.json"] as { scans: HistoryItem[] }).scans[0] as HistoryItem;
const OFFLINE = "offline";
const SILENCE = "silence"; // the answer never comes
const SIGNED_OUT = "You were signed out. Sign in again.";
const UNAVAILABLE = "the sign-in service is unavailable, try again in a minute";

type Answer = [status: number, body: unknown] | typeof OFFLINE | typeof SILENCE;

function person(login: string, role: Role = "analyst"): Answer {
  return [200, { user: { id: "0", login, organisation: "acme", role } }];
}

function error(status: number, text: string): Answer {
  return [status, { error: text }];
}

const NOBODY = error(401, "authentication required");

/** The server: each call ("METHOD /path") takes the next of its answers, and its last one again and again. */
function server(answers: Record<string, Answer[]>) {
  const all: Record<string, Answer[]> = {
    "GET /api/version": [[200, { version: "1", rules_version: "a39288cb01ce" }]],
    "GET /api/history": [[200, { scans: [] }]],
    ...answers,
  };
  const calls: { call: string; body: unknown }[] = [];
  vi.stubGlobal("fetch", vi.fn<typeof fetch>((input, init) => {
    const call = `${init?.method ?? "GET"} ${(input as string).split("?")[0]}`;
    calls.push({ call, body: typeof init?.body === "string" ? JSON.parse(init.body) : null });
    const queue = all[call] ?? [];
    const answer = queue.length > 1 ? queue.shift() : queue[0];
    if (answer === SILENCE) {
      return new Promise(() => {});
    }
    if (answer === undefined || answer === OFFLINE) {
      return Promise.reject(new TypeError("network"));
    }
    return Promise.resolve(new Response(JSON.stringify(answer[1]), { status: answer[0] }));
  }));
  return { calls, of: (call: string) => calls.filter((made) => made.call === call) };
}

function open(path = "/") {
  return render(<MemoryRouter initialEntries={[path]}><Visits /></MemoryRouter>);
}

function type(label: string, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

function press(name: string) {
  fireEvent.click(screen.getByRole("button", { name }));
}

async function signInAs(name: string, password = "a password") {
  await screen.findByRole("heading", { name: "Sign in" });
  type("Name", name);
  type("Password", password);
  press("Sign in");
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("the start", () => {
  it("shows the page to somebody who is signed in", async () => {
    server({ "GET /api/session": [person("anna")] });
    open("/history");
    expect(await screen.findByText("anna@acme")).toBeTruthy();
    expect(await screen.findByText(/History: the latest/)).toBeTruthy();
  });

  it("shows nobody the sign-in form after exactly one request, without a notice", async () => {
    const { calls } = server({ "GET /api/session": [NOBODY] });
    open();
    await screen.findByRole("heading", { name: "Sign in" });
    expect(calls.map((made) => made.call)).toEqual(["GET /api/session"]);
    expect(screen.getByRole("status").textContent).toBe("");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it.each([["the sign-in service is down", error(503, UNAVAILABLE), UNAVAILABLE], ["there is no connection", OFFLINE as Answer, "The request failed."]])(
    "says so when %s, and tries again", async (_, answer, text) => {
      server({ "GET /api/session": [answer, person("anna")] });
      open();
      expect((await screen.findByRole("alert")).textContent).toBe(text);
      press("Try again");
      expect(await screen.findByText("anna@acme")).toBeTruthy();
    });

  it("lets a person leave although the sign-in service is down", async () => {
    server({ "GET /api/session": [error(503, UNAVAILABLE)], "DELETE /api/session": [error(503, "this browser is signed out, but")] });
    open();
    await screen.findByRole("alert");
    press("Sign out");
    await screen.findByRole("heading", { name: "Sign in" });
    expect(screen.getByRole("status").textContent).toBe("this browser is signed out, but");
  });
});

describe("the sign-in form", () => {
  it("signs in and shows the page at the same address", async () => {
    const { of } = server({ "GET /api/session": [NOBODY], "POST /api/session": [error(401, "wrong name or password"), person("anna")] });
    open("/history");
    await signInAs("anna@acme", "wrong");
    expect((await screen.findByRole("alert")).textContent).toBe("wrong name or password");
    expect(screen.getByRole("status").textContent).toBe(""); // a refused sign-in is no sign-out
    await signInAs("anna@acme", "right");
    expect(await screen.findByText(/History: the latest/)).toBeTruthy();
    expect(of("POST /api/session").map((made) => made.body)).toEqual([
      { name: "anna@acme", password: "wrong" }, { name: "anna@acme", password: "right" }]);
  });

  it("asks for an own password in place of a temporary one", async () => {
    const { of } = server({ "GET /api/session": [NOBODY],
      "POST /api/session": [[200, { new_password_required: true }], error(400, "choose another"), person("ben")] });
    open();
    await signInAs("ben@acme", "temporary");
    const first = await screen.findByLabelText("Choose your own password");
    expect(document.activeElement).toBe(first);
    expect(first.getAttribute("autocomplete")).toBe("new-password");
    type("Choose your own password", "a long new password");
    type("The same password again", "another one");
    expect(screen.getByRole("alert").textContent).toBe("The two passwords are not the same.");
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Save and sign in" }).disabled).toBe(true);
    type("The same password again", "a long new password");
    press("Save and sign in");
    await waitFor(() => expect(screen.getByRole("alert").textContent).toBe("choose another"));
    press("Save and sign in");
    expect(await screen.findByText("ben@acme")).toBeTruthy();
    expect(of("POST /api/session")[2]?.body).toEqual({ name: "ben@acme", password: "temporary", new_password: "a long new password" });
  });
});

describe("signing out", () => {
  it.each([
    ["ends the visit", [200, { status: "signed out" }] as Answer,
      "Signed out of this browser. Your other browsers stay signed in; changing your password signs them all out."],
    ["shows the server's words when the session lives on", error(503, "this browser is signed out, but"), "this browser is signed out, but"],
  ])("%s", async (_, answer, notice) => {
    server({ "GET /api/session": [person("anna")], "DELETE /api/session": [answer] });
    open();
    await screen.findByText("anna@acme");
    press("Sign out");
    await screen.findByRole("heading", { name: "Sign in" });
    expect(screen.getByRole("status").textContent).toBe(notice);
    expect(screen.queryByText("anna@acme")).toBeNull();
  });

  it("keeps the person on the page when no answer comes", async () => {
    server({ "GET /api/session": [person("anna")], "DELETE /api/session": [OFFLINE] });
    open();
    await screen.findByText("anna@acme");
    press("Sign out");
    expect((await screen.findByRole("alert")).textContent).toBe("You are still signed in. Try again before you leave this computer.");
    expect(screen.getByText("anna@acme")).toBeTruthy();
  });

  it("leaves nothing of one person for the next", async () => {
    const row = { ...ROW, sender_domain: "only-anna-saw-this.example" };
    server({ "GET /api/session": [person("anna")], "DELETE /api/session": [[200, { status: "signed out" }]],
      "POST /api/session": [person("ben")], "GET /api/history": [[200, { scans: [row] }], SILENCE] });
    const { container } = open("/");
    fireEvent.change(await screen.findByLabelText(/Raw email/), { target: { value: "a mail of anna's" } });
    fireEvent.click(screen.getByRole("link", { name: "History" }));
    await screen.findByText("only-anna-saw-this[.]example");
    press("Sign out");
    await signInAs("ben@acme");
    await screen.findByText("ben@acme");
    expect(screen.getByText("Loading…")).toBeTruthy(); // asked for again: the old rows must not stand in meanwhile
    expect(container.textContent).not.toContain("only-anna");
    fireEvent.click(screen.getByRole("link", { name: "Scan" }));
    expect(screen.getByLabelText<HTMLTextAreaElement>(/Raw email/).value).toBe("");
    expect(container.textContent).not.toContain("anna");
  });
});

describe("a session that has ended", () => {
  it("shows the sign-in form in place, with a sentence", async () => {
    server({ "GET /api/session": [person("anna")], "GET /api/history": [NOBODY], "POST /api/session": [person("anna")] });
    open("/history");
    await screen.findByRole("heading", { name: "Sign in" });
    expect(screen.getByRole("status").textContent).toBe(SIGNED_OUT);
  });

  it("is not a session that a 503 interrupts", async () => {
    server({ "GET /api/session": [person("anna")], "GET /api/history": [error(503, UNAVAILABLE)] });
    open("/history");
    expect((await screen.findByRole("alert")).textContent).toBe(UNAVAILABLE);
    expect(screen.getByText("anna@acme")).toBeTruthy();
  });

  it("does not end the next visit with a late answer to the last one", async () => {
    let late: (answer: Response) => void = () => {};
    const { calls } = server({ "GET /api/session": [person("anna")], "DELETE /api/session": [[200, {}]], "POST /api/session": [person("ben")] });
    const answered = globalThis.fetch;
    vi.stubGlobal("fetch", vi.fn<typeof fetch>((input, init) =>
      (input as string).startsWith("/api/history") ? new Promise((resolve) => { late = resolve; }) : answered(input, init)));
    open("/history");
    await screen.findByText("anna@acme");
    const answerAnna = late;
    press("Sign out");
    await signInAs("ben@acme");
    await screen.findByText("ben@acme");
    await act(async () => {
      answerAnna(new Response(JSON.stringify({ error: "authentication required" }), { status: 401 }));
      await new Promise((resolve) => setTimeout(resolve, 20));
    });
    expect(screen.getByText("ben@acme")).toBeTruthy();
    expect(calls.filter((made) => made.call === "POST /api/session").length).toBe(1);
  });
});

describe("the password page", () => {
  async function change(answers: Record<string, Answer[]>) {
    const made = server({ "GET /api/session": [person("anna")], ...answers });
    open("/password");
    await screen.findByRole("heading", { name: "Change your password" });
    type("Current password", "the old one");
    type("New password", "a long new password");
    type("The same password again", "a long new password");
    press("Change password");
    return made;
  }

  it("signs out everywhere, and the next sign-in shows the scan page", async () => {
    const { of } = await change({ "PUT /api/session/password": [[200, { status: "password changed" }]], "POST /api/session": [person("anna")] });
    await screen.findByRole("heading", { name: "Sign in" });
    expect(screen.getByRole("status").textContent).toBe(
      "Password changed. Sign in with the new one. Your other browsers were signed out too.");
    expect(of("PUT /api/session/password")[0]?.body).toEqual({ current: "the old one", new: "a long new password" });
    await signInAs("anna@acme", "a long new password");
    expect(await screen.findByRole("heading", { name: "Scan an email" })).toBeTruthy();
  });

  it("shows the server's words above the sign-in form when the current password was wrong", async () => {
    await change({ "PUT /api/session/password": [error(401, "the current password is wrong, sign in again")] });
    await screen.findByRole("heading", { name: "Sign in" });
    expect(screen.getByRole("status").textContent).toBe("the current password is wrong, sign in again");
  });

  it("stays on the page with any other error", async () => {
    await change({ "PUT /api/session/password": [error(429, "too many wrong passwords for this name")] });
    expect((await screen.findByRole("alert")).textContent).toBe("too many wrong passwords for this name");
    expect(screen.getByText("anna@acme")).toBeTruthy();
  });
});
