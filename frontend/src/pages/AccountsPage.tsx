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

const SIGNED_OUT = "This signs them out everywhere within 5 minutes.";

/** The people of the admin's own organisation. The server decides who may do this; the page only asks. */
export function AccountsPage({ person }: { person: Person }) {
  const client = useQueryClient();
  const query = useQuery({ queryKey: ["users"], queryFn: users });
  const [issued, setIssued] = useState<Issued | null>(null);
  // Every action reads the list again, after an error too: one that broke off may have changed something. gcTime 0: a
  // temporary password in an answer is kept nowhere but in `issued`, which goes with the page.
  const action = useMutation({
    mutationFn: (run: () => Promise<Issued | null>) => run(),
    onSuccess: (password) => setIssued((before) => password ?? before),
    onSettled: () => client.invalidateQueries({ queryKey: ["users"] }),
    gcTime: 0,
  });
  const nameOf = (login: string) => `${login}@${person.organisation}`;
  const act = (run: () => Promise<Issued | null>, question?: string) => {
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

  return (
    <div className="space-y-4">
      <div role="status">{issued ? <TemporaryPassword key={issued.password} {...issued} /> : null}</div>
      {action.isError ? <Banner tone="red">{action.error.message}</Banner> : null}
      {query.isPending ? <p className="text-sm text-slate-600">Loading…</p> : null}
      {query.isError ? <Banner tone="red">{query.error.message}</Banner> : null}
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
                            onSave={(role) => act(() => changeUser(user.id, { role }), `Give ${nameOf(user.login)} the role ${role}?`)} />
                        )}
                      </td>
                      <td className="py-1.5 pr-3">
                        {user.disabled ? "disabled" : "active"}
                        {user.must_change_password ? ", has not signed in yet" : ""}
                      </td>
                      <td className="py-1.5">
                        {user.id === person.id ? "this is you" : (
                          <Actions user={user} name={nameOf(user.login)} busy={action.isPending} act={act} />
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
    onAdd(login, role, () => setLogin(""));
  };
  return (
    <form onSubmit={submit} className="flex flex-wrap items-start gap-4">
      <Field label="Login" autoComplete="off" value={login} onChange={setLogin} hint={`They sign in as login@${organisation}.`} />
      <div>
        <p className="mb-1 text-sm font-medium text-slate-800" aria-hidden="true">Role</p>
        <Select label="Role" value={role} options={ROLES} onChange={setRole} />
      </div>
      <div className="pt-6">
        <Button type="submit" disabled={busy}>Add</Button>
      </div>
    </form>
  );
}

/** The role with its own Save button; no role at all is somebody whose last change of role broke off. */
function RoleOf({ name, role, busy, onSave }: { name: string; role: Role | null; busy: boolean; onSave: (role: Role) => void }) {
  const [chosen, setChosen] = useState(role);
  return (
    <span className="flex items-center gap-2">
      <Select label={`Role of ${name}`} value={chosen} options={ROLES} onChange={setChosen} empty="no role: choose one" />
      <Button kind="secondary" label={`Save the role of ${name}`} disabled={busy || chosen === null || chosen === role}
        onClick={() => { if (chosen !== null) onSave(chosen); }}>Save</Button>
    </span>
  );
}

function Actions({ user, name, busy, act }: {
  user: User;
  name: string;
  busy: boolean;
  act: (run: () => Promise<Issued | null>, question?: string) => void;
}) {
  return (
    <span className="flex flex-wrap gap-2">
      {user.disabled ? (
        <Button kind="secondary" label={`Enable ${name}`} disabled={busy}
          onClick={() => act(() => changeUser(user.id, { disabled: false }))}>Enable</Button>
      ) : (
        <Button kind="secondary" label={`Disable ${name}`} disabled={busy}
          onClick={() => act(() => changeUser(user.id, { disabled: true }), `Disable ${name}?`)}>Disable</Button>
      )}
      <Button kind="secondary" label={`Reset the password of ${name}`} disabled={busy}
        onClick={() => act(async () => ({ name, password: await resetPassword(user.id) }), `Reset the password of ${name}?`)}>
        Reset password
      </Button>
    </span>
  );
}
