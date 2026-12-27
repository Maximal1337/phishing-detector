// Signing in and out as the page sees it: the start, the first password, the own password, the accounts an admin looks
// after, and that nothing of one person is left for the next.
import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, describe, expect, it, vi } from "vitest";

import { Visits } from "../App";
import type { HistoryItem, Role, User } from "../api/types";

const fixtures = import.meta.glob<unknown>("../api/fixtures/*.json", { import: "default", eager: true });
const ROW = (fixtures["../api/fixtures/history.json"] as { scans: HistoryItem[] }).scans[0] as HistoryItem;
const OFFLINE = "offline";
const SILENCE = "silence"; // the answer never comes
const SIGNED_OUT = "You were signed out. Sign in again.";
const UNAVAILABLE = "the sign-in service is unavailable, try again in a minute";
const STILL_HERE = "You are still signed in. Try again before you leave this computer.";

type Answer = [status: number, body: unknown] | typeof OFFLINE | typeof SILENCE;

function person(login: string, role: Role = "analyst"): Answer {
  return [200, { user: { id: "0", login, organisation: "acme", role } }];
}

function error(status: number, text: string): Answer {
  return [status, { error: text }];
}

const NOBODY = error(401, "authentication required");

/**
 * The server: each call ("METHOD /path") takes the next of its answers, and its last one again and again. A text is sent
 * as it is, like a proxy's error page.
 */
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
      return new Promise((_, reject) => { init?.signal?.addEventListener("abort", () => reject(new Error("aborted"))); });
    }
    if (answer === undefined || answer === OFFLINE) {
      return Promise.reject(new TypeError("network"));
    }
    return Promise.resolve(new Response(typeof answer[1] === "string" ? answer[1] : JSON.stringify(answer[1]), { status: answer[0] }));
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

/** What the hidden field says, in a form that doesn't ask for the name. */
function nameForThePasswordManager() {
  return document.querySelector<HTMLInputElement>('input[autocomplete="username"][hidden]')?.value;
}

async function signInAs(name: string, password = "a password") {
  await screen.findByRole("heading", { name: "Sign in" });
  type("Name", name);
  type("Password", password);
  press("Sign in");
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("the start", () => {
  it("shows the page to somebody who is signed in", async () => {
    server({ "GET /api/session": [person("anna")] });
    open("/history");
    expect(await screen.findByText("anna@acme")).toBeTruthy();
    expect(await screen.findByText(/^The latest 100 scans of acme$/)).toBeTruthy();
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
    expect(await screen.findByText(/^The latest 100 scans of acme$/)).toBeTruthy();
    expect(of("POST /api/session").map((made) => made.body)).toEqual([
      { name: "anna@acme", password: "wrong" }, { name: "anna@acme", password: "right" }]);
  });

  it("keeps focus in the password field during sign-in and after a wrong password", async () => {
    server({ "GET /api/session": [NOBODY] });
    open();
    const password = await screen.findByLabelText<HTMLInputElement>("Password");
    let respond!: (response: Response) => void;
    vi.mocked(fetch).mockReturnValueOnce(new Promise(resolve => { respond = resolve; }));
    type("Name", "ben@acme");
    type("Password", "wrong");
    password.focus();
    fireEvent.submit(password.form!);
    await waitFor(() => expect(password.readOnly).toBe(true));
    expect(screen.getByLabelText<HTMLInputElement>("Name").readOnly).toBe(true);
    expect(document.activeElement).toBe(password);
    respond(Response.json({ error: "wrong name or password" }, { status: 401 }));
    await screen.findByRole("alert");
    expect(document.activeElement).toBe(password);
    expect(password.readOnly).toBe(false);
  });

  it("asks for an own password in place of a temporary one", async () => {
    const { of } = server({ "GET /api/session": [NOBODY],
      "POST /api/session": [[200, { new_password_required: true }], error(400, "choose another"), person("ben")] });
    open();
    await signInAs("ben@acme", "temporary");
    const first = await screen.findByLabelText("Choose your own password");
    expect(document.activeElement).toBe(first);
    expect(first.getAttribute("autocomplete")).toBe("new-password");
    expect(nameForThePasswordManager()).toBe("ben@acme");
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

  it.each([
    ["the server doesn't know", error(503, "your new password may already be set"), "your new password may already be set"],
    ["the account has no role", error(403, "this account has no role"), "this account has no role"],
    ["the temporary one no longer works", error(401, "wrong name or password"), "wrong name or password"],
    ["no answer comes", OFFLINE as Answer, "The request failed."],
  ])("asks for name and password again when the own one may already hold: %s", async (_, answer, text) => {
    const { of } = server({ "GET /api/session": [NOBODY],
      "POST /api/session": [[200, { new_password_required: true }], error(429, "sign-in is busy"), answer, person("ben")] });
    open();
    await signInAs("ben@acme", "temporary");
    await screen.findByLabelText("Choose your own password");
    type("Choose your own password", "a long new password");
    type("The same password again", "a long new password");
    press("Save and sign in");
    expect((await screen.findByRole("alert")).textContent).toBe("sign-in is busy");
    press("Save and sign in"); // a 429 leaves the form as it is
    const password = await screen.findByLabelText<HTMLInputElement>("Password");
    expect(screen.getByRole("alert").textContent).toBe(text);
    expect([password.value, screen.getByLabelText<HTMLInputElement>("Name").value]).toEqual(["", "ben@acme"]);
    type("Password", "a long new password");
    press("Sign in");
    expect(await screen.findByText("ben@acme")).toBeTruthy();
    expect(of("POST /api/session")[3]?.body).toEqual({ name: "ben@acme", password: "a long new password" });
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

  it.each([
    ["no answer comes", OFFLINE as Answer],
    ["a load balancer answers", [502, "<html>Bad Gateway</html>"] as Answer],
    ["the request is refused", error(403, "cross-site request refused")],
    ["the sign-in service is down before the cookies are cleared", error(503, "sign-in is not configured")],
  ])("keeps the person on the page when %s", async (_, answer) => {
    server({ "GET /api/session": [person("anna")], "DELETE /api/session": [answer] });
    open();
    await screen.findByText("anna@acme");
    press("Sign out");
    expect((await screen.findByRole("alert")).textContent).toBe(STILL_HERE);
    expect(screen.getByText("anna@acme")).toBeTruthy();
  });

  it("gives up after 10 seconds without an answer", async () => {
    server({ "GET /api/session": [person("anna")], "DELETE /api/session": [SILENCE] });
    open();
    await screen.findByText("anna@acme");
    vi.useFakeTimers();
    press("Sign out");
    await act(async () => { await vi.advanceTimersByTimeAsync(9_999); });
    expect(screen.queryByRole("alert")).toBeNull();
    await act(async () => { await vi.advanceTimersByTimeAsync(5); });
    expect(screen.getByRole("alert").textContent).toBe(STILL_HERE);
  });

  it("unlocks Scan after a timeout without losing the email or resending it", async () => {
    const { of } = server({ "GET /api/session": [person("anna")], "POST /api/scan": [SILENCE] });
    open();
    const text = await screen.findByLabelText<HTMLTextAreaElement>(/Raw email/);
    fireEvent.change(text, { target: { value: "a pasted mail" } });
    const button = screen.getByRole<HTMLButtonElement>("button", { name: "Scan" });
    vi.useFakeTimers();
    fireEvent.click(button);
    await act(async () => { await vi.advanceTimersByTimeAsync(119_999); });
    expect(button.disabled).toBe(true);
    await act(async () => { await vi.advanceTimersByTimeAsync(5); });
    expect(screen.getByText("The request timed out.")).toBeTruthy();
    expect(button.disabled).toBe(false);
    expect(text.value).toBe("a pasted mail");
    expect(of("POST /api/scan")).toHaveLength(1);
  });

  it("is tried, and a pasted mail stays, although the browser says it is offline", async () => {
    const { of } = server({ "GET /api/session": [person("anna"), error(503, UNAVAILABLE)], "DELETE /api/session": [OFFLINE] });
    open();
    fireEvent.change(await screen.findByLabelText(/Raw email/), { target: { value: "a pasted mail" } });
    try {
      act(() => { window.dispatchEvent(new Event("offline")); });
      press("Sign out");
      expect((await screen.findByRole("alert")).textContent).toBe(STILL_HERE);
    } finally {
      act(() => { window.dispatchEvent(new Event("online")); });
    }
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(of("GET /api/session").length).toBe(1);
    expect(screen.getByLabelText<HTMLTextAreaElement>(/Raw email/).value).toBe("a pasted mail");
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

  it("keeps all three password fields read-only while saving", async () => {
    await change({ "PUT /api/session/password": [SILENCE] });
    const button = screen.getByRole<HTMLButtonElement>("button", { name: "Change password" });
    await waitFor(() => expect(button.disabled).toBe(true));
    for (const label of ["Current password", "New password", "The same password again"]) {
      expect(screen.getByLabelText<HTMLInputElement>(label).readOnly).toBe(true);
    }
  });

  it("signs out everywhere, and the next sign-in shows the scan page", async () => {
    const { of } = await change({ "PUT /api/session/password": [[200, { status: "password changed" }]], "POST /api/session": [person("anna")] });
    await screen.findByRole("heading", { name: "Sign in" });
    expect(screen.getByRole("status").textContent).toBe(
      "Password changed. Sign in with the new one. Your other browsers were signed out too.");
    expect(of("PUT /api/session/password")[0]?.body).toEqual({ current: "the old one", new: "a long new password" });
    await signInAs("anna@acme", "a long new password");
    expect(await screen.findByRole("heading", { name: "Scan an email" })).toBeTruthy();
  });

  it.each([
    ["the current password was wrong", 401, "the current password is wrong, sign in again"],
    ["the change stopped half-way", 503, "the password may have been changed; sign in with the new one, or else with the old one"],
  ])("shows the server's words above the sign-in form when %s", async (_, status, text) => {
    await change({ "PUT /api/session/password": [error(status, text)] });
    await screen.findByRole("heading", { name: "Sign in" });
    expect(screen.getByRole("status").textContent).toBe(text);
  });

  it.each([[429, "too many wrong passwords for this name"], [503, UNAVAILABLE]])("stays on the page with any other error: %s", async (status, text) => {
    await change({ "PUT /api/session/password": [error(status, text)] });
    expect((await screen.findByRole("alert")).textContent).toBe(text);
    expect(screen.getByText("anna@acme")).toBeTruthy();
    expect(nameForThePasswordManager()).toBe("anna@acme");
  });
});

describe("two tabs of one browser", () => {
  /** A tab with its own page; its reload starts the page anew, as the browser does. */
  function tab(path: string) {
    const start = () => render(<MemoryRouter initialEntries={[path]}><Visits reload={reload} /></MemoryRouter>);
    const reload = vi.fn<() => void>(() => {
      page.unmount();
      page = start();
    });
    let page = start();
    const see = () => within(page.container);
    const find = (text: string) => waitFor(() => see().getAllByText(text)); // in the page as it is by then
    return { reload, see, find, text: () => page.container.textContent };
  }

  it("both show the sign-in form after a sign-out in one, and the next person after a sign-in", async () => {
    const row = { ...ROW, sender_domain: "only-anna-saw-this.example" };
    server({ "GET /api/session": [person("anna"), person("anna"), NOBODY, person("ben")], "DELETE /api/session": [[200, { status: "signed out" }]],
      "POST /api/session": [error(401, "wrong name or password"), person("ben")], "GET /api/history": [[200, { scans: [row] }], [200, { scans: [] }]] });
    const a = tab("/");
    await a.find("anna@acme");
    const b = tab("/history");
    await b.find("only-anna-saw-this[.]example");

    fireEvent.click(a.see().getByRole("button", { name: "Sign out" }));
    await b.find("name@organisation");
    expect(b.text()).not.toContain("anna");
    expect([a.reload.mock.calls.length, b.reload.mock.calls.length]).toEqual([0, 1]);
    expect(a.see().getByRole("status").textContent).toContain("Signed out of this browser.");

    const signIn = () => fireEvent.click(a.see().getByRole("button", { name: "Sign in" }));
    fireEvent.change(a.see().getByLabelText("Name"), { target: { value: "ben@acme" } });
    fireEvent.change(a.see().getByLabelText("Password"), { target: { value: "a password" } });
    signIn();
    await a.see().findByRole("alert"); // a refused sign-in is no news for the other tab
    signIn();
    await b.find("ben@acme");
    expect(b.text()).not.toContain("anna");
    expect([a.reload.mock.calls.length, b.reload.mock.calls.length]).toEqual([0, 2]);
  });

  it.each([["somebody", person("anna"), "anna@acme"], ["nobody", NOBODY, "Sign in"]])("leave each other alone while %s is signed in and nothing happens",
    async (_, answer, shown) => {
      const { of } = server({ "GET /api/session": [answer] });
      const tabs = [tab("/"), tab("/")];
      for (const one of tabs) {
        await one.find(shown);
      }
      await new Promise((resolve) => setTimeout(resolve, 100));
      expect(tabs.map((one) => one.reload.mock.calls.length)).toEqual([0, 0]);
      expect(of("GET /api/session").length).toBe(2);
    });
});

describe("the accounts page", () => {
  const PATCH_BEN = "PATCH /api/users/2";
  const ben: User = { id: "2", login: "ben", role: "employee", disabled: false, must_change_password: false };
  const olga: User = { ...ben, id: "0", login: "olga", role: "admin" };
  const list = (...users: User[]): Answer => [200, { users, truncated: false }];
  const cell = (name: string, column: number) => screen.getByRole("rowheader", { name }).closest("tr")?.children[column]?.textContent;
  const said = () => screen.getByRole("status").textContent;
  const issued = (password: string): Answer =>
    [201, { user: { id: "3", login: "cy", organisation: "acme", role: "analyst" }, temporary_password: password }];

  async function openAccounts(answers: Record<string, Answer[]>, confirmed = true) {
    const ask = vi.fn<(question?: string) => boolean>(() => confirmed);
    vi.stubGlobal("confirm", ask);
    const made = server({ "GET /api/session": [person("olga", "admin")], "GET /api/users": [list(ben, olga)], ...answers });
    open("/");
    fireEvent.click(await screen.findByRole("link", { name: "Accounts" }));
    await screen.findByRole("heading", { name: "Accounts of acme" });
    return { ...made, ask };
  }

  it.each(["employee", "analyst"] as const)("has no link for an %s", async (role) => {
    server({ "GET /api/session": [person("ben", role)] });
    open();
    await screen.findByText("ben@acme");
    expect(screen.queryByRole("link", { name: "Accounts" })).toBeNull();
  });

  it("shows somebody without the right only the server's words", async () => {
    server({ "GET /api/session": [person("ben")], "GET /api/users": [error(403, "not allowed")] });
    open("/accounts");
    expect((await screen.findByRole("alert")).textContent).toBe("not allowed");
    expect(screen.queryByRole("button", { name: "Add" })).toBeNull();
  });

  it("lists the people, and leaves the own account alone", async () => {
    const halfway: User = { ...ben, id: "3", login: "cy", role: null };
    const eva: User = { ...ben, id: "4", login: "eva", disabled: true, must_change_password: true };
    await openAccounts({ "GET /api/users": [[200, { users: [ben, halfway, eva, olga], truncated: true }]] });
    expect([cell("ben@acme", 2), cell("eva@acme", 2)]).toEqual(["active", "disabled, has a temporary password"]);
    expect([cell("olga@acme", 1), cell("olga@acme", 3)]).toEqual(["admin", "this is you"]);
    expect(screen.queryByRole("button", { name: /olga/ })).toBeNull();
    expect(screen.getByLabelText<HTMLSelectElement>("Role of cy@acme").selectedOptions[0]?.textContent).toBe("no role: choose one");
    expect(screen.getByRole<HTMLButtonElement>("button", { name: "Save the role of cy@acme" }).disabled).toBe(true);
    expect(screen.getByText(/^Not everybody is shown/)).toBeTruthy();
  });

  it("shows a new person's temporary password once", async () => {
    const writeText = vi.fn<(text: string) => Promise<void>>().mockRejectedValueOnce(new Error("denied")).mockResolvedValue();
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    try {
      const { calls, ask } = await openAccounts({
        "GET /api/users": [list(olga), list({ ...ben, must_change_password: true }, olga)],
        "POST /api/users": [[201, { user: { id: "2", login: "ben", organisation: "acme", role: "analyst" }, temporary_password: "k7m2p9" }]] });
      expect(screen.queryByText(/^Not everybody/)).toBeNull();
      type("Login", "Ben");
      type("Role", "analyst");
      press("Add");
      const shown = await screen.findByText("k7m2p9");
      expect(shown.closest('[role="status"]')?.textContent).toBe(
        "Temporary password of ben@acme: k7m2p9 CopyIt is shown only now and works for 7 days.");
      expect(document.activeElement).toBe(screen.getByRole("button", { name: "Copy" }));
      await waitFor(() => expect(cell("ben@acme", 2)).toBe("active, has a temporary password"));
      expect(calls.find((made) => made.call === "POST /api/users")?.body).toEqual({ login: "Ben", role: "analyst" });
      expect(ask).not.toHaveBeenCalled();
      expect(screen.getByLabelText<HTMLInputElement>("Login").value).toBe("");
      expect(screen.getByLabelText<HTMLSelectElement>("Role").value).toBe("employee"); // the next one is no analyst by accident
      press("Copy");
      fireEvent.click(await screen.findByRole("button", { name: "Not copied: select it by hand" }));
      await screen.findByRole("button", { name: "Copied" });
      expect(writeText.mock.calls).toEqual([["k7m2p9"], ["k7m2p9"]]);

      fireEvent.click(screen.getByRole("link", { name: "Scan" }));
      fireEvent.click(screen.getByRole("link", { name: "Accounts" }));
      await screen.findByRole("rowheader", { name: "ben@acme" });
      expect(document.body.textContent).not.toContain("k7m2p9");
    } finally {
      Reflect.deleteProperty(navigator, "clipboard");
    }
  });

  it("shows the password also when the answer has nothing else", async () => {
    await openAccounts({ "POST /api/users": [[201, { user: { id: null, login: "cy", organisation: "acme", role: "employee" }, temporary_password: "k7m2p9" }]] });
    type("Login", " Cy ");
    press("Add");
    await screen.findByText("k7m2p9");
    expect(said()).toContain("Temporary password of cy@acme: k7m2p9");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("keeps a shown password through everything but a reset of the same person", async () => {
    await openAccounts({ "POST /api/users": [issued("k7m2p9")], [PATCH_BEN]: [[200, {}]],
      "GET /api/users": [list(ben, olga), error(503, "sign-in is busy"), list(ben, { ...ben, id: "3", login: "cy" }, olga)],
      "POST /api/users/2/password": [error(503, UNAVAILABLE)], "POST /api/users/3/password": [error(503, "reset it again")] });
    type("Login", "cy");
    press("Add");
    await screen.findByText("k7m2p9");
    expect((await screen.findByRole("alert")).textContent).toBe("sign-in is busy"); // the list, read again
    press("Try again");
    await screen.findByRole("rowheader", { name: "cy@acme" });
    expect(said()).toContain("k7m2p9");

    press("Disable ben@acme");
    await screen.findByText("ben@acme is disabled.");
    expect(said()).toContain("k7m2p9");
    await waitFor(() => expect(screen.getByRole<HTMLButtonElement>("button", { name: "Reset the password of ben@acme" }).disabled).toBe(false));
    press("Reset the password of ben@acme");
    expect((await screen.findByRole("alert")).textContent).toBe(UNAVAILABLE);
    expect(said()).toMatch(/^Temporary password of cy@acme: k7m2p9/); // and the sentence of the last action is gone
    press("Reset the password of cy@acme");
    await waitFor(() => expect(screen.getByRole("alert").textContent).toBe("reset it again"));
    expect(said()).toBe("");
  });

  it("locks the login and role while a new account is being created", async () => {
    await openAccounts({ "POST /api/users": [SILENCE] });
    type("Login", "cy");
    press("Add");
    await waitFor(() => expect(screen.getByLabelText<HTMLInputElement>("Login").readOnly).toBe(true));
    expect(screen.getByLabelText<HTMLSelectElement>("Role").disabled).toBe(true);
  });

  it("switches every button off while an action runs", async () => {
    await openAccounts({ [PATCH_BEN]: [SILENCE] });
    const names = ["Add", "Save the role of ben@acme", "Disable ben@acme", "Reset the password of ben@acme"];
    const off = () => names.map((name) => screen.getByRole<HTMLButtonElement>("button", { name }).disabled);
    expect(off()).toEqual([false, false, false, false]);
    press("Disable ben@acme");
    await waitFor(() => expect(off()).toEqual([true, true, true, true]));
  });

  it("asks before a change that signs the person out, and does nothing without a yes", async () => {
    const { calls, ask } = await openAccounts({}, false);
    const before = calls.length;
    type("Role of ben@acme", "admin");
    press("Save the role of ben@acme");
    press("Disable ben@acme");
    press("Reset the password of ben@acme");
    expect(ask.mock.calls.map(([question]) => question)).toEqual([
      "Give ben@acme the role admin? This signs them out everywhere within 5 minutes.",
      "Disable ben@acme? This signs them out everywhere within 5 minutes.",
      "Reset the password of ben@acme? This signs them out everywhere within 5 minutes."]);
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(calls.length).toBe(before);
  });

  it("changes a role, disables, enables and resets", async () => {
    const analyst: User = { ...ben, role: "analyst" };
    const { of, ask } = await openAccounts({
      "GET /api/users": [list(ben, olga), list(analyst, olga), list({ ...analyst, disabled: true }, olga), list(analyst, olga)],
      [PATCH_BEN]: [[200, {}]], "POST /api/users/2/password": [[200, { temporary_password: "w4x8y3" }]] });
    type("Role of ben@acme", "analyst");
    press("Save the role of ben@acme");
    await screen.findByText("ben@acme has the role analyst now.");
    await waitFor(() => expect(screen.getByLabelText<HTMLSelectElement>("Role of ben@acme").value).toBe("analyst"));
    await waitFor(() => expect(screen.getByRole<HTMLButtonElement>("button", { name: "Disable ben@acme" }).disabled).toBe(false));
    press("Disable ben@acme");
    const enable = await screen.findByRole<HTMLButtonElement>("button", { name: "Enable ben@acme" });
    await waitFor(() => expect(enable.disabled).toBe(false));
    expect(said()).toBe("ben@acme is disabled.");
    press("Enable ben@acme");
    await screen.findByText("ben@acme is enabled.");
    await waitFor(() => expect(screen.getByRole<HTMLButtonElement>("button", { name: "Disable ben@acme" }).disabled).toBe(false));
    expect(ask).toHaveBeenCalledTimes(2); // enabling signs nobody out
    press("Reset the password of ben@acme");
    expect((await screen.findByText("w4x8y3")).closest('[role="status"]')?.textContent).toContain("ben@acme");
    expect(of(PATCH_BEN).map((made) => made.body)).toEqual([{ role: "analyst" }, { disabled: true }, { disabled: false }]);
  });

  it("lets the same change of role be made again when only the sign-out was missing", async () => {
    const { of } = await openAccounts({ "GET /api/users": [list(ben, olga), list({ ...ben, role: "analyst" }, olga)],
      [PATCH_BEN]: [error(503, UNAVAILABLE), [200, {}]] });
    type("Role of ben@acme", "analyst");
    press("Save the role of ben@acme");
    await screen.findByRole("alert");
    await waitFor(() => expect(screen.getByRole<HTMLButtonElement>("button", { name: "Save the role of ben@acme" }).disabled).toBe(false));
    expect(screen.getByLabelText<HTMLSelectElement>("Role of ben@acme").value).toBe("analyst");
    press("Save the role of ben@acme");
    await screen.findByText("ben@acme has the role analyst now.");
    expect(of(PATCH_BEN).map((made) => made.body)).toEqual([{ role: "analyst" }, { role: "analyst" }]);
  });

  it("shows the server's words and the list as it is after a change that broke off", async () => {
    await openAccounts({ "GET /api/users": [list(ben, olga), list({ ...ben, role: null }, olga)], [PATCH_BEN]: [error(503, UNAVAILABLE)] });
    type("Role of ben@acme", "admin");
    press("Save the role of ben@acme");
    expect((await screen.findByRole("alert")).textContent).toBe(UNAVAILABLE);
    await waitFor(() => expect(screen.getByLabelText<HTMLSelectElement>("Role of ben@acme").value).toBe(""));
  });
});
