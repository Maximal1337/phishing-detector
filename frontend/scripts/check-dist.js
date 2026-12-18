// After `vite build`: dist/ must hold nothing inline, nothing from another origin and no links, so the API's CSP
// "default-src 'self'" needs no exception (the checks are in dist-checks.js). It fails the image build with a thrown
// error; it prints nothing when everything holds.
import { URL } from "node:url";

import { distProblems } from "./dist-checks.js";

const problems = distProblems(new URL("../dist/", import.meta.url));
if (problems.length) {
  throw new Error(`dist: ${problems.join("; ")}`);
}
