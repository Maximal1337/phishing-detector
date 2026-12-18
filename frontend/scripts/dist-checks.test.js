// The build check must fail on what it guards against, not only pass on today's build.
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";

import { cssProblems, distProblems, htmlProblems } from "./dist-checks.js";

const SCRIPT = '<script type="module" crossorigin src="/assets/index-a1.js"></script>';
const STYLESHEET = '<link rel="stylesheet" crossorigin href="/assets/index-b2.css">';

/** An index.html like the one Vite writes, with extra markup in the head and the body. */
function page(head = "", body = "") {
  return `<!doctype html><html lang="en"><head><meta charset="UTF-8" /><title>t</title>${SCRIPT}${STYLESHEET}${head}</head>` +
    `<body><div id="root"></div>${body}</body></html>`;
}

describe("the dist check of index.html", () => {
  it("passes Vite's output", () => {
    expect(htmlProblems(page())).toEqual([]);
  });

  it("fails on inline code and styles, however the attributes are written", () => {
    const problems = htmlProblems(page("<script>alert(1)</script><style>p{}</style>", "<p onclick = 'x()' style =color:red>p</p>"));
    expect(problems).toEqual([
      "an inline <script>",
      "a <style>",
      "an inline event handler onclick on <p>",
      "a style attribute on <p>",
    ]);
  });

  it("fails on links, data: URIs and other origins in any URL attribute", () => {
    const problems = htmlProblems(
      page(
        "<link rel=icon href='data:image/png;base64,AAAA'>",
        '<A HREF="/history">h</A><img srcset="/assets/a.png 1x, https://evil.example/b.png 2x"><object data=//evil.example/x></object>',
      ),
    );
    expect(problems).toEqual([
      "a link (<a) in the text",
      'href="data:image/png;base64,AAAA" on <link>, outside /assets/',
      "a <a>",
      'href="/history" on <a>, outside /assets/',
      'srcset="https://evil.example/b.png" on <img>, outside /assets/',
      'data="//evil.example/x" on <object>, outside /assets/',
    ]);
  });

  it("fails on a missing asset, hidden markup and a page without its module script", () => {
    expect(htmlProblems(page(), (path) => path.endsWith(".js"))).toEqual(["a missing asset /assets/index-b2.css"]);
    expect(htmlProblems(page("", "<template><img src=x></template><noscript>n</noscript>"))).toEqual(["a <template>", "a <noscript>"]);
    expect(htmlProblems("<!doctype html><title>t</title>")).toEqual(["no module script under /assets/"]);
  });
});

describe("the dist check of the CSS", () => {
  it("passes /assets/ URLs and fails on data: URIs, other origins and @import", () => {
    expect(cssProblems("a{background:url(/assets/x.png)}@font-face{src:url('/assets/f.woff2')}")).toEqual([]);
    expect(cssProblems('a{background:url("data:image/svg+xml,<svg/>")}b{background:url(//evil.example/x.png)}')).toHaveLength(2);
    expect(cssProblems("@import 'https://evil.example/x.css';")).toEqual(["an @import"]);
  });

  it("reads index.html and every CSS file of a build", () => {
    const dir = mkdtempSync(join(tmpdir(), "dist-"));
    try {
      mkdirSync(join(dir, "assets"));
      writeFileSync(join(dir, "index.html"), page());
      writeFileSync(join(dir, "assets", "index-a1.js"), "");
      writeFileSync(join(dir, "assets", "index-b2.css"), "a{background:url(https://evil.example/x.png)}");
      expect(distProblems(pathToFileURL(dir + "/"))).toEqual(["assets/index-b2.css: url(https://evil.example/x.png), outside /assets/"]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
