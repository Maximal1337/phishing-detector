import { MutationCache, QueryCache, QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { BrowserRouter, NavLink, Route, Routes } from "react-router";

import { ApiError, session, version } from "./api/client";
import type { Person } from "./api/types";
import { Banner, Button } from "./components/ui";
import { SIGN_IN_CALL, useSignOut, type Become } from "./lib/visit";
import { AccountsPage } from "./pages/AccountsPage";
import { DashboardPage } from "./pages/DashboardPage";
import { HistoryPage } from "./pages/HistoryPage";
import { PasswordPage } from "./pages/PasswordPage";
import { ScanPage } from "./pages/ScanPage";
import { SignInPage } from "./pages/SignInPage";

const SIGNED_OUT = "You were signed out. Sign in again.";

/** `onSignedOut` gets the sentence for the sign-in form when a call finds that nobody is signed in any more. */
export function newQueryClient(onSignedOut: (notice: string) => void = () => {}): QueryClient {
  const onError = (error: Error, meta: Record<string, unknown> | undefined) => {
    if (error instanceof ApiError && error.status === 401 && meta !== SIGN_IN_CALL) {
      onSignedOut(error.message === "authentication required" ? SIGNED_OUT : error.message);
    }
  };
  return new QueryClient({
    queryCache: new QueryCache({ onError: (error, query) => onError(error, query.meta) }),
    mutationCache: new MutationCache({ onError: (error, _input, _result, mutation) => onError(error, mutation.meta) }),
    // One attempt: a failed read is shown at once (a 503 is a service being down, not worth retrying in a loop). And always
    // an attempt: by default TanStack Query holds every call back while the browser says it is offline, without a word, a
    // sign-out too, and asks everything again when it is back, which would replace the page and the mail pasted in it.
    defaultOptions: { queries: { networkMode: "always", retry: false, refetchOnWindowFocus: false }, mutations: { networkMode: "always" } },
  });
}

function NavItem({ to, children }: { to: string; children: string }) {
  return (
    <NavLink
      to={to}
      end
      className={({ isActive }) =>
        `rounded px-3 py-1.5 text-sm focus:outline-none focus-visible:ring-2 focus-visible:ring-sky-600 ${isActive ? "bg-slate-900 text-white" : "text-slate-700 hover:bg-slate-200"}`
      }
    >
      {children}
    </NavLink>
  );
}

function Footer() {
  const query = useQuery({ queryKey: ["version"], queryFn: version });
  return (
    <footer className="mt-8 border-t border-slate-200 pt-3 text-xs text-slate-500">
      {query.data ? `API ${query.data.version} · rules ${query.data.rules_version}` : query.isError ? "Version unavailable" : ""}
    </footer>
  );
}

function Frame({ header, children }: { header?: ReactNode; children: ReactNode }) {
  return (
    <div className="mx-auto max-w-5xl px-4 py-6">
      <header className="mb-6 flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-lg font-semibold text-slate-900">Phishing triage</h1>
        {header}
      </header>
      {children}
    </div>
  );
}

export function Layout({ person, become }: { person: Person; become: Become }) {
  const leaving = useSignOut(become);
  return (
    <Frame
      header={
        <>
          <nav aria-label="Main" className="flex gap-1">
            <NavItem to="/">Scan</NavItem>
            <NavItem to="/history">History</NavItem>
            <NavItem to="/dashboard">Dashboard</NavItem>
            {person.role === "admin" ? <NavItem to="/accounts">Accounts</NavItem> : null}
          </nav>
          <div className="flex flex-wrap items-center gap-2 text-sm text-slate-700">
            <span>{`${person.login}@${person.organisation}`}</span>
            <NavItem to="/password">Change password</NavItem>
            <Button kind="secondary" disabled={leaving.isPending} onClick={() => leaving.mutate()}>Sign out</Button>
          </div>
        </>
      }
    >
      {leaving.isError ? (
        <div className="mb-4">
          <Banner tone="red">You are still signed in. Try again before you leave this computer.</Banner>
        </div>
      ) : null}
      <main>
        <Routes>
          <Route path="/" element={<ScanPage />} />
          <Route path="/history" element={<HistoryPage person={person} />} />
          <Route path="/dashboard" element={<DashboardPage />} />
          <Route path="/password" element={<PasswordPage person={person} become={become} />} />
          <Route path="/accounts" element={<AccountsPage person={person} />} />
        </Routes>
      </main>
      <Footer />
    </Frame>
  );
}

function SignedOut({ notice, become }: { notice: string; become: Become }) {
  return (
    <Frame>
      <main>
        <SignInPage notice={notice} become={become} />
      </main>
    </Frame>
  );
}

/** The page's first question: who is signed in? Without an answer nobody is shown as signed out, only the reason. */
function Start({ become }: { become: Become }) {
  const query = useQuery({ queryKey: ["session"], queryFn: session, meta: SIGN_IN_CALL });
  const leaving = useSignOut(become);
  if (query.isSuccess) {
    return <Layout person={query.data} become={become} />;
  }
  if (query.error instanceof ApiError && query.error.status === 401) {
    return <SignedOut notice="" become={become} />;
  }
  return (
    <Frame>
      <main>
        {query.error ? (
          <div className="space-y-3">
            <Banner>{query.error instanceof ApiError ? query.error.message : "The request failed."}</Banner>
            <div className="flex gap-2">
              <Button disabled={query.isFetching} onClick={() => void query.refetch()}>Try again</Button>
              <Button kind="secondary" disabled={leaving.isPending} onClick={() => leaving.mutate()}>Sign out</Button>
            </div>
            {leaving.isError ? <Banner tone="red">You are still signed in. Try again before you leave this computer.</Banner> : null}
          </div>
        ) : (
          <p role="status" className="text-sm text-slate-600">Loading…</p>
        )}
      </main>
    </Frame>
  );
}

const loadAnew = () => window.location.reload();

type Who = { person: Person } | { notice: string } | null;

/**
 * One visit: from one sign-in or sign-out to the next. Each starts with a new query client under a new React key, so no
 * answer, form text or error of the last person is left for the next one. The browser's other tabs share the cookies, so
 * they load anew when a visit begins or ends here. What a tab finds out by itself at its start is no news to the others:
 * otherwise tabs would reload each other for ever.
 */
export function Visits({ reload = loadAnew }: { reload?: () => void }) {
  const [visit, setVisit] = useState<{ number: number; who: Who }>({ number: 0, who: null });
  const latest = useRef(0);
  const notifyTabs = useRef<(() => void) | null>(null);
  useEffect(() => {
    const key = "phishdet-visits";
    let channel: BroadcastChannel;
    try {
      channel = new BroadcastChannel(key);
    } catch {
      // Older browsers and restricted contexts can lack the channel or refuse its creation.
      // Only the other tabs receive storage events. Ignore the removal to avoid a second reload.
      const changed = (event: StorageEvent) => {
        if (event.key === key && event.newValue === "changed") reload();
      };
      window.addEventListener("storage", changed);
      notifyTabs.current = () => {
        try {
          localStorage.setItem(key, "changed");
          localStorage.removeItem(key);
        } catch {
          // Storage may also be blocked. The current tab must still finish signing in or out.
        }
      };
      return () => {
        notifyTabs.current = null;
        window.removeEventListener("storage", changed);
      };
    }
    channel.onmessage = reload;
    notifyTabs.current = () => channel.postMessage("a visit began or ended");
    return () => {
      notifyTabs.current = null;
      channel.close();
    };
  }, [reload]);
  const { number, who } = visit;
  const become: Become = (next) => {
    if (latest.current !== number) {
      return; // only the visit on the screen may end itself: a late answer to an earlier one changes nothing
    }
    latest.current = number + 1;
    setVisit({ number: number + 1, who: next });
    notifyTabs.current?.();
  };
  return <Visit key={number} who={who} become={become} />;
}

function Visit({ who, become }: { who: Who; become: Become }) {
  const [client] = useState(() => newQueryClient((notice) => become({ notice })));
  return (
    <QueryClientProvider client={client}>
      {who === null ? <Start become={become} />
        : "person" in who ? <Layout person={who.person} become={become} />
          : <SignedOut notice={who.notice} become={become} />}
    </QueryClientProvider>
  );
}

export function App() {
  return (
    <BrowserRouter>
      <Visits />
    </BrowserRouter>
  );
}
