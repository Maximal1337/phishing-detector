// After `vite build`: dist/index.html must hold nothing inline, so CSP "default-src 'self'" needs no exception.
// It fails the image build with a thrown error; it prints nothing when everything holds.
import { existsSync, readFileSync } from "node:fs";
import { URL } from "node:url";

const dist = new URL("../dist/", import.meta.url);
const html = readFileSync(new URL("index.html", dist), "utf8");

const problems = [];
const scripts = [...html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)];
for (const [tag, body] of scripts) {
  if (!/\bsrc=/.test(tag) || body.trim()) problems.push("an inline <script>");
}
if (/<style\b/i.test(html)) problems.push("an inline <style>");
if (/\sstyle=/i.test(html)) problems.push("a style attribute");
if (/\son[a-z]+=/i.test(html)) problems.push("an inline event handler");
if (/(src|href)="(data:|https?:|\/\/)/i.test(html)) problems.push("a data: URI or another origin");
for (const [, path] of html.matchAll(/(?:src|href)="(\/assets\/[^"]+)"/g)) {
  if (!existsSync(new URL("." + path, dist))) problems.push(`a missing asset ${path}`);
}
if (!/<script type="module" crossorigin src="\/assets\/[^"]+\.js"><\/script>/.test(html)) problems.push("no module script under /assets/");
if (problems.length) {
  throw new Error(`dist/index.html: ${problems.join(", ")}`);
}
