import { useMutation } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";
import { useNavigate } from "react-router";

import { changePassword } from "../api/client";
import { Banner, Button, Card, Field, NewPasswordFields } from "../components/ui";
import type { Become } from "../lib/visit";

const CHANGED = "Password changed. Sign in with the new one. Your other browsers were signed out too.";

/** The own password. A wrong current one signs the person out (a 401, App.tsx); so does the change itself. */
export function PasswordPage({ become }: { become: Become }) {
  const navigate = useNavigate();
  const [current, setCurrent] = useState("");
  const [chosen, setChosen] = useState("");
  const [again, setAgain] = useState("");
  const mutation = useMutation({
    mutationFn: () => changePassword(current, chosen),
    onSuccess: async () => {
      await navigate("/", { replace: true }); // the next sign-in shows the scan page
      become({ notice: CHANGED });
    },
  });
  const differ = again !== "" && again !== chosen;
  const submit = (event: FormEvent) => {
    event.preventDefault();
    mutation.mutate();
  };
  return (
    <div className="mx-auto max-w-md">
      <Card title="Change your password">
        <form onSubmit={submit} className="space-y-4">
          <Field label="Current password" type="password" autoComplete="current-password" value={current} onChange={setCurrent} />
          <NewPasswordFields label="New password" chosen={chosen} again={again} onChosen={setChosen} onAgain={setAgain} />
          <p className="text-xs text-slate-600">All your browsers are signed out, this one too.</p>
          {differ ? <Banner>The two passwords are not the same.</Banner> : null}
          {mutation.isError ? <Banner tone="red">{mutation.error.message}</Banner> : null}
          <Button type="submit" disabled={mutation.isPending || differ}>Change password</Button>
        </form>
      </Card>
    </div>
  );
}
