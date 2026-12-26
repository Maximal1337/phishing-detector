import { fireEvent, render, screen } from "@testing-library/react";
import { StrictMode } from "react";
import { MemoryRouter } from "react-router";
import { afterEach, expect, it, vi } from "vitest";

import { Visits } from "./App";

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

function open() {
  const reload = vi.fn();
  vi.stubGlobal("fetch", vi.fn<typeof fetch>((_, init) => {
    if (init?.method === "DELETE") return Promise.resolve(Response.json({}));
    return Promise.resolve(Response.json({ user: { id: "1", login: "anna", organisation: "acme", role: "employee" } }));
  }));
  const page = render(<StrictMode><MemoryRouter><Visits reload={reload} /></MemoryRouter></StrictMode>);
  return { reload, unmount: page.unmount };
}

it("opens without BroadcastChannel and reloads once per visit change in another tab", async () => {
  vi.stubGlobal("BroadcastChannel", undefined);
  const { reload, unmount } = open();
  await screen.findByText("anna@acme");
  const signal = () => window.dispatchEvent(new StorageEvent("storage", { key: "phishdet-visits", newValue: "changed" }));
  window.dispatchEvent(new StorageEvent("storage", { key: "unrelated", newValue: "changed" }));
  expect(reload).not.toHaveBeenCalled();
  signal();
  window.dispatchEvent(new StorageEvent("storage", { key: "phishdet-visits", newValue: null }));
  expect(reload).toHaveBeenCalledOnce();
  unmount();
  signal();
  expect(reload).toHaveBeenCalledOnce();
});

it("sends only a transient marker when the browser refuses to create the channel", async () => {
  vi.stubGlobal("BroadcastChannel", class {
    constructor() { throw new DOMException("Blocked", "SecurityError"); }
  });
  const write = vi.spyOn(Storage.prototype, "setItem");
  const { reload } = open();
  await screen.findByText("anna@acme");
  expect(write).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Sign out" }));
  await screen.findByRole("heading", { name: "Sign in" });
  expect(write).toHaveBeenCalledExactlyOnceWith("phishdet-visits", "changed");
  expect(localStorage.getItem("phishdet-visits")).toBeNull();
  expect(reload).not.toHaveBeenCalled();
});

it("still signs out in this tab when both browser APIs are unavailable", async () => {
  vi.stubGlobal("BroadcastChannel", undefined);
  vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => { throw new DOMException("Blocked", "SecurityError"); });
  open();
  await screen.findByText("anna@acme");
  fireEvent.click(screen.getByRole("button", { name: "Sign out" }));
  await screen.findByRole("heading", { name: "Sign in" });
  expect(screen.queryByText("anna@acme")).toBeNull();
});
