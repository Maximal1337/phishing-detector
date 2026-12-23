// The UI never turns server data into HTML, code or links.
// Every source file except the tests is read as text and searched for the APIs that would allow it. Navigation uses
// react-router's NavLink with a fixed `to=`, so no source needs `href=` or `src=` at all.
const sources = import.meta.glob<string>(["./**/*.{ts,tsx}", "!./**/*.test.{ts,tsx}"], {
  query: "?raw",
  import: "default",
  eager: true,
});

const FORBIDDEN = [
  "dangerouslySetInnerHTML",
  "innerHTML",
  "outerHTML",
  "insertAdjacentHTML",
  "setHTMLUnsafe",
  "createContextualFragment",
  "document.write",
  "eval(",
  "new Function",
  "Function(",
  "createElement(",
  "href=",
  "src=",
  "srcDoc",
  "javascript:",
];

describe("the UI sources", () => {
  it("are all found", () => {
    // A wrong glob would make every check below pass on nothing.
    expect(Object.keys(sources)).toEqual(
      expect.arrayContaining(["./App.tsx", "./pages/ScanPage.tsx", "./pages/HistoryPage.tsx", "./pages/DashboardPage.tsx",
        "./pages/SignInPage.tsx", "./pages/PasswordPage.tsx", "./pages/AccountsPage.tsx", "./components/ui.tsx", "./api/client.ts", "./lib/visit.ts"]),
    );
  });

  it.each(FORBIDDEN)("never use %s", (api) => {
    for (const [file, text] of Object.entries(sources)) {
      expect(text.includes(api), file).toBe(false);
    }
  });
});
