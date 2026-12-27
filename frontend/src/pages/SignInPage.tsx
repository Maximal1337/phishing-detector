import { useMutation } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { ApiError, signIn } from "../api/client";
import { Banner, Button, Card, Field, HiddenName, NewPasswordFields } from "../components/ui";
import { SIGN_IN_CALL, type Become } from "../lib/visit";

/**
 * Name and password; with a temporary password the same form then asks for the person's own one, and sends all three.
 * They are kept only in this component, until the answer comes.
 */
export function SignInPage({ notice, become }: { notice: string; become: Become }) {
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [choosing, setChoosing] = useState(false);
  const [chosen, setChosen] = useState("");
  const [again, setAgain] = useState("");
  const mutation = useMutation({
    mutationFn: () => signIn(name, password, choosing ? chosen : undefined),
    onSuccess: (person) => {
      if (person) {
        become({ person });
      } else {
        setChoosing(true);
      }
    },
    onError: (error) => {
      // 400 refuses the new password, 429 asks to wait: the same form again. After anything else the new password may
      // already hold, and then each further try with the temporary one counts as a wrong password.
      if (choosing && !(error instanceof ApiError && (error.status === 400 || error.status === 429))) {
        setChoosing(false);
        setPassword("");
        setChosen("");
        setAgain("");
      }
    },
    meta: SIGN_IN_CALL,
  });
  const differ = choosing && again !== "" && again !== chosen;
  const submit = (event: FormEvent) => {
    event.preventDefault();
    mutation.mutate();
  };
  return (
    <div className="mx-auto max-w-md space-y-4">
      <p role="status" className="text-sm text-slate-700">{notice}</p>
      <Card title="Sign in">
        <form onSubmit={submit} className="space-y-4">
          {choosing ? (
            <>
              <p className="text-sm text-slate-700">{`This password of ${name.trim()} works only once.`}</p>
              <HiddenName name={name.trim()} />
              <NewPasswordFields label="Choose your own password" chosen={chosen} again={again} onChosen={setChosen}
                onAgain={setAgain} readOnly={mutation.isPending} autoFocus />
            </>
          ) : (
            <>
              <Field label="Name" autoComplete="username" hint="name@organisation" value={name} onChange={setName}
                readOnly={mutation.isPending} />
              <Field label="Password" type="password" autoComplete="current-password" value={password} onChange={setPassword}
                readOnly={mutation.isPending} />
            </>
          )}
          {differ ? <Banner>The two passwords are not the same.</Banner> : null}
          {mutation.isError ? <Banner tone="red">{mutation.error.message}</Banner> : null}
          <Button type="submit" disabled={mutation.isPending || differ}>{choosing ? "Save and sign in" : "Sign in"}</Button>
        </form>
      </Card>
      <p className="text-xs text-slate-600">
        Forgot your password, or does your first password no longer work? If you have just chosen your own one, try that
        first. An admin of your organisation can give you a new one.
      </p>
    </div>
  );
}
