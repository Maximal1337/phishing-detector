import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { BrowserRouter, NavLink, Route, Routes } from "react-router";

import { version } from "./api/client";
import { DashboardPage } from "./pages/DashboardPage";
import { HistoryPage } from "./pages/HistoryPage";
import { ScanPage } from "./pages/ScanPage";

export function newQueryClient(): QueryClient {
  // One attempt: a failed read is shown at once (a 503 is the database being down, not worth retrying in a loop).
  return new QueryClient({ defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } } });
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

export function Layout() {
  return (
    <div className="mx-auto max-w-5xl px-4 py-6">
      <header className="mb-6 flex flex-wrap items-center justify-between gap-3">
        <h1 className="text-lg font-semibold text-slate-900">Phishing triage</h1>
        <nav aria-label="Main" className="flex gap-1">
          <NavItem to="/">Scan</NavItem>
          <NavItem to="/history">History</NavItem>
          <NavItem to="/dashboard">Dashboard</NavItem>
        </nav>
      </header>
      <main>
        <Routes>
          <Route path="/" element={<ScanPage />} />
          <Route path="/history" element={<HistoryPage />} />
          <Route path="/dashboard" element={<DashboardPage />} />
        </Routes>
      </main>
      <Footer />
    </div>
  );
}

export function App({ client = newQueryClient() }: { client?: QueryClient }) {
  return (
    <QueryClientProvider client={client}>
      <BrowserRouter>
        <Layout />
      </BrowserRouter>
    </QueryClientProvider>
  );
}
