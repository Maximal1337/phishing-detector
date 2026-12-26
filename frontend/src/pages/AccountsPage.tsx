import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent } from "react";

import { addUser, changeUser, resetPassword, users } from "../api/client";
import { ROLES, type Person, type Role, type User } from "../api/types";
import { Banner, Button, Card, CopyButton, Field, Select } from "../components/ui";

/** A temporary password and whose it is. */
interface Issued {
  name: string;
  password: string;
}

/** Asks first if there is a question, then runs one action: what it gives is a new password, or a sentence to show. */
type Act = (run: () => Promise<Issued | string>, question?: string) => void;

const SIGNED_OUT = "This signs them out everywhere within 5 minutes.";

/** The people of the admin's own organisation. The server decides who may do this; the page only asks. */
export function AccountsPage({ person }: { person: Person }) {
  const client = useQueryClient();
  const query = useQuery({ queryKey: ["users"], queryFn: users });
  const [issued, setIssued] = useState<Issued | null>(null);
  const [said, setSaid] = useState("");
  // Every action reads the list again, after an error too: one that broke off may have changed something. gcTime 0: a
  // temporary password in an answer is kept nowhere but in `issued`, which goes with the page.
  const action = useMutation({
    mutationFn: (run: () => Promise<Issued | string>) => run(),
    onMutate: () => setSaid(""),
    onSuccess: (result) => (typeof result === "string" ? setSaid(result) : setIssued(result)),
    onSettled: () => client.invalidateQueries({ queryKey: ["users"] }),
    gcTime: 0,
  });
  const nameOf = (login: string) => `${login}@${person.organisation}`;
  const act: Act = (run, question) => {
    if (question === undefined || window.confirm(`${question} ${SIGNED_OUT}`)) {
      action.mutate(run);
    }
  };
  const add = (login: string, role: Role, done: () => void) =>
    act(async () => {
      const made = await addUser(login, role);
      done();
      return { name: nameOf(made.login), password: made.password };
    });
  const setRole = (user: User, role: Role) =>
    act(async () => {
      await changeUser(user.id, { role });
      return `${nameOf(user.login)} has the role ${role} now.`;
    }, `Give ${nameOf(user.login)} the role ${role}?`);
  const setDisabled = (user: User, disabled: boolean) =>
    act(async () => {
      await changeUser(user.id, { disabled });
      return `${nameOf(user.login)} is ${disabled ? "disabled" : "enabled"}.`;
    }, disabled ? `Disable ${nameOf(user.login)}?` : undefined);
  const reset = (user: User) =>
    act(async () => {
      const name = nameOf(user.login);
      setIssued((before) => (before?.name === name ? null : before)); // may stop working, however this ends
      return { name, password: await resetPassword(user.id) };
    }, `Reset the password of ${nameOf(user.login)}?`);

  return (
    <div className="space-y-4">
      {/* Not atomic: a screen reader reads what is new, and not a password that is still there once more. */}
      <div role="status" aria-atomic="false" className="space-y-2">
        {said ? <p className="text-sm text-slate-900">{said}</p> : null}
        {issued ? <TemporaryPassword key={issued.password} {...issued} /> : null}
      </div>
      {action.isError ? <Banner tone="red">{action.error.message}</Banner> : null}
      {query.isPending ? <p className="text-sm text-slate-600">Loading…</p> : null}
      {query.isError ? (
        <>
          <Banner tone="red">{query.error.message}</Banner>
          <Button disabled={query.isFetching} onClick={() => void query.refetch()}>Try again</Button>
        </>
      ) : null}
      {query.isSuccess ? (
        <>
          <Card title="Add a person">
            <AddPerson organisation={person.organisation} busy={action.isPending} onAdd={add} />
          </Card>
          <Card title={`Accounts of ${person.organisation}`}>
            {query.data.truncated ? (
              <p className="mb-3 text-sm text-slate-700">Not everybody is shown: the list ends after 1,000 analysts and employees.</p>
            ) : null}
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b border-slate-200 text-left text-slate-600">
                    <th className="py-1.5 pr-3 font-medium">Name</th>
                    <th className="py-1.5 pr-3 font-medium">Role</th>
                    <th className="py-1.5 pr-3 font-medium">State</th>
                    <th className="py-1.5 font-medium">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {query.data.users.map((user) => (
                    <tr key={user.id} className="border-b border-slate-100">
                      <th scope="row" className="py-1.5 pr-3 text-left font-mono text-xs font-normal">{nameOf(user.login)}</th>
                      <td className="py-1.5 pr-3">
                        {user.id === person.id ? user.role : (
                          <RoleOf key={user.role} name={nameOf(user.login)} role={user.role} busy={action.isPending}
                            onSave={(role) => setRole(user, role)} />
                        )}
                      </td>
                      <td className="py-1.5 pr-3">
                        {user.disabled ? "disabled" : "active"}
                        {user.must_change_password ? ", has a temporary password" : ""}
                      </td>
                      <td className="py-1.5">
                        {user.id === person.id ? "this is you" : (
                          <Actions name={nameOf(user.login)} disabled={user.disabled} busy={action.isPending}
                            onDisabled={(disabled) => setDisabled(user, disabled)} onReset={() => reset(user)} />
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </>
      ) : null}
    </div>
  );
}

function TemporaryPassword({ name, password }: Issued) {
  return (
    <div className="rounded-md border border-sky-300 bg-sky-50 px-4 py-3 text-sm text-slate-900">
      <p>
        Temporary password of <span className="font-mono">{name}</span>:{" "}
        <span className="font-mono font-semibold">{password}</span> <CopyButton value={password} autoFocus />
      </p>
      <p>It is shown only now and works for 7 days.</p>
    </div>
  );
}

function AddPerson({ organisation, busy, onAdd }: {
  organisation: string;
  busy: boolean;
  onAdd: (login: string, role: Role, done: () => void) => void;
}) {
  const [login, setLogin] = useState("");
  const [role, setRole] = useState<Role>("employee");
  const submit = (event: FormEvent) => {
    event.preventDefault();
    onAdd(login, role, () => {
      setLogin("");
      setRole("employee"); // so the next one doesn't become an admin by accident
    });
  };
  return (
    <form onSubmit={submit}>
      <fieldset disabled={busy} className="flex flex-wrap items-start gap-4">
        <Field label="Login" autoComplete="off" value={login} onChange={setLogin} hint={`They sign in as login@${organisation}.`} />
        <div>
          <p className="mb-1 text-sm font-medium text-slate-800" aria-hidden="true">Role</p>
          <Select label="Role" value={role} options={ROLES} onChange={setRole} />
        </div>
        <div className="pt-6">
          <Button type="submit" disabled={busy}>Add</Button>
        </div>
      </fieldset>
    </form>
  );
}

/**
 * The role with its own Save button; no role at all is somebody whose last change of role broke off. The role they have can
 * be saved too: when the change went through but not the sign-out, the same change again is the way to end their sessions.
 */
function RoleOf({ name, role, busy, onSave }: { name: string; role: Role | null; busy: boolean; onSave: (role: Role) => void }) {
  const [chosen, setChosen] = useState(role);
  return (
    <span className="flex items-center gap-2">
      <Select label={`Role of ${name}`} value={chosen} options={ROLES} onChange={setChosen} empty="no role: choose one" />
      <Button kind="secondary" label={`Save the role of ${name}`} disabled={busy || chosen === null}
        onClick={() => { if (chosen !== null) onSave(chosen); }}>Save</Button>
    </span>
  );
}

function Actions({ name, disabled, busy, onDisabled, onReset }: {
  name: string;
  disabled: boolean;
  busy: boolean;
  onDisabled: (disabled: boolean) => void;
  onReset: () => void;
}) {
  const word = disabled ? "Enable" : "Disable";
  return (
    <span className="flex flex-wrap gap-2">
      <Button kind="secondary" label={`${word} ${name}`} disabled={busy} onClick={() => onDisabled(!disabled)}>{word}</Button>
      <Button kind="secondary" label={`Reset the password of ${name}`} disabled={busy} onClick={onReset}>Reset password</Button>
    </span>
  );
}
