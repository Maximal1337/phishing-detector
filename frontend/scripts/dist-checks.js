// The checks behind check-dist.js, exported so dist-checks.test.js can show that each one fails on bad input.
// The API serves the UI under CSP "default-src 'self'": dist/ must hold nothing inline, nothing from another origin and
// no links, so the policy needs no exception.
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { URL } from "node:url";

import { JSDOM } from "jsdom";

// Attributes that load or point to a URL: each one must point into /assets/.
const URL_ATTRIBUTES = new Set(["src", "href", "srcset", "poster", "data", "action", "formaction", "background", "xlink:href"]);

// Elements the page never needs. <a> is a link; <base> changes where every relative URL points; the walk below can't
// see inside <template>, and <noscript> holds markup a browser with scripts reads as plain text.
const FORBIDDEN_ELEMENTS = new Set(["a", "base", "noscript", "style", "template"]);

/** The URLs of a srcset value: the first word of each comma-separated candidate. */
function srcsetUrls(value) {
  return value
    .split(",")
    .map((candidate) => candidate.trim().split(/\s+/)[0] ?? "")
    .filter(Boolean);
}

/**
 * Problems in an index.html, as short phrases (none when it holds). assetExists(path) says whether a /assets/ path is
 * in the build.
 */
export function htmlProblems(html, assetExists = () => true) {
  const problems = [];
  // On the raw text too, as the old UI's test of its index.html did: a link anywhere, even where the parser sees none.
  if (/<a[\s/>]/i.test(html)) {
    problems.push("a link (<a) in the text");
  }
  const { document } = new JSDOM(html).window;
  for (const element of document.querySelectorAll("*")) {
    const tag = element.localName;
    if (FORBIDDEN_ELEMENTS.has(tag)) {
      problems.push(`a <${tag}>`);
    }
    if (tag === "script" && (!element.hasAttribute("src") || element.textContent.trim())) {
      problems.push("an inline <script>");
    }
    for (const { name, value } of element.attributes) {
      if (name === "style") {
        problems.push(`a style attribute on <${tag}>`);
      } else if (name.startsWith("on")) {
        problems.push(`an inline event handler ${name} on <${tag}>`);
      } else if (URL_ATTRIBUTES.has(name)) {
        for (const url of name === "srcset" ? srcsetUrls(value) : [value.trim()]) {
          if (!url.startsWith("/assets/")) {
            problems.push(`${name}="${url}" on <${tag}>, outside /assets/`);
          } else if (!assetExists(url)) {
            problems.push(`a missing asset ${url}`);
          }
        }
      }
    }
  }
  if (!document.querySelector('script[type="module"][src^="/assets/"]')) {
    problems.push("no module script under /assets/");
  }
  return problems;
}

/** Problems in a built CSS file: a url() outside /assets/ (a data: URI or another origin), or an @import. */
export function cssProblems(css) {
  const problems = [];
  for (const [, target] of css.matchAll(/url\(\s*["']?([^"')]*)/gi)) {
    if (!target.trim().startsWith("/assets/")) {
      problems.push(`url(${target.length > 40 ? target.slice(0, 40) + "…" : target}), outside /assets/`);
    }
  }
  if (/@import\b/i.test(css)) {
    problems.push("an @import");
  }
  return problems;
}

/** Every problem in a build directory (a file: URL ending in "/"): its index.html and its assets/*.css. */
export function distProblems(dist) {
  const html = readFileSync(new URL("index.html", dist), "utf8");
  const problems = htmlProblems(html, (path) => existsSync(new URL("." + path, dist))).map((problem) => `index.html: ${problem}`);
  const assets = new URL("assets/", dist);
  for (const name of readdirSync(assets).filter((file) => file.endsWith(".css"))) {
    const css = readFileSync(new URL(name, assets), "utf8");
    problems.push(...cssProblems(css).map((problem) => `assets/${name}: ${problem}`));
  }
  return problems;
}
