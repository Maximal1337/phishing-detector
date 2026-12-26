import { useMutation } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router";

import { ApiError, changePassword } from "../api/client";
import type { Person } from "../api/types";
import { Banner, Button, Card, Field, HiddenName, NewPasswordFields } from "../components/ui";
import type { Become } from "../lib/visit";

const CHANGED = "Password changed. Sign in with the new one. Your other browsers were signed out too.";

/**
 * The own password. A wrong current one signs the person out (a 401, App.tsx); so does the change itself, also one that
 * stopped half-way: the server's words, which begin with "the password", then say which password counts.
 */
export function PasswordPage({ person, become }: { person: Person; become: Become }) {
  const navigate = useNavigate();
  const [current, setCurrent] = useState("");
  const [chosen, setChosen] = useState("");
  const [again, setAgain] = useState("");
  const leave = async (notice: string) => {
    await navigate("/", { replace: true }); // the next sign-in shows the scan page
    become({ notice });
  };
  const mutation = useMutation({
    mutationFn: () => changePassword(current, chosen),
    onSuccess: () => leave(CHANGED),
    onError: async (error) => {
      if (error instanceof ApiError && error.status === 503 && error.message.startsWith("the password")) {
        await leave(error.message);
      }
    },
  });
  const differ = again !== "" && again !== chosen;
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (mutation.isPending || differ) return;
    mutation.mutate();
  };
  return (
    <div className="mx-auto max-w-md">
      <Card title="Change your password">
        <form onSubmit={submit}>
          <fieldset disabled={mutation.isPending} className="space-y-4">
            <HiddenName name={`${person.login}@${person.organisation}`} />
            <Field label="Current password" type="password" autoComplete="current-password" value={current} onChange={setCurrent} />
            <NewPasswordFields label="New password" chosen={chosen} again={again} onChosen={setChosen} onAgain={setAgain} />
            <p className="text-xs text-slate-600">All your browsers are signed out, this one too.</p>
            {differ ? <Banner>The two passwords are not the same.</Banner> : null}
            {mutation.isError ? <Banner tone="red">{mutation.error.message}</Banner> : null}
            <Button type="submit" disabled={differ}>Change password</Button>
          </fieldset>
        </form>
      </Card>
    </div>
  );
}
