import { QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { afterEach, expect, it, vi } from "vitest";

import { newQueryClient } from "../App";
import { PasswordPage } from "./PasswordPage";

afterEach(() => vi.unstubAllGlobals());

it("locks all password fields while saving and allows corrections after a rejection", async () => {
  let finish!: (response: Response) => void;
  const pending = new Promise<Response>((resolve) => { finish = resolve; });
  const send = vi.fn<typeof fetch>(() => pending);
  vi.stubGlobal("fetch", send);
  const person = { id: "1", login: "anna", organisation: "acme", role: "employee" } as const;
  render(
    <QueryClientProvider client={newQueryClient()}>
      <MemoryRouter><PasswordPage person={person} become={vi.fn()} /></MemoryRouter>
    </QueryClientProvider>,
  );
  const current = screen.getByLabelText("Current password");
  const chosen = screen.getByLabelText("New password");
  const again = screen.getByLabelText("The same password again");
  const button = screen.getByRole<HTMLButtonElement>("button", { name: "Change password" });
  fireEvent.change(current, { target: { value: "previous password" } });
  for (const input of [chosen, again]) {
    fireEvent.change(input, { target: { value: "a different password" } });
  }
  fireEvent.click(button);
  await waitFor(() => expect(button.matches(":disabled")).toBe(true));
  for (const input of [current, chosen, again]) expect(input.matches(":disabled")).toBe(true);
  fireEvent.submit(button.form!);
  finish(Response.json({ error: "choose another" }, { status: 400 }));
  await screen.findByText("choose another");
  expect(send).toHaveBeenCalledOnce();
  for (const control of [current, chosen, again, button]) expect(control.matches(":disabled")).toBe(false);
  fireEvent.change(chosen, { target: { value: "another new password" } });
  expect(button.matches(":disabled")).toBe(true);
});
