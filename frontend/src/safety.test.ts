// The UI never turns server data into HTML or code (a port of tests/test_webapp.py:152-158).
// Every source file except the tests is read as text and searched for the APIs that would allow it.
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
  "document.write",
  "eval(",
  "new Function",
];

describe("the UI sources", () => {
  it("are found", () => {
    expect(Object.keys(sources).length).toBeGreaterThan(0);
  });

  it.each(FORBIDDEN)("never use %s", (api) => {
    for (const [file, text] of Object.entries(sources)) {
      expect(text.includes(api), file).toBe(false);
    }
  });
});
