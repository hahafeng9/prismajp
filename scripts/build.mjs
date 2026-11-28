// Copies the app's source files into the build output. The server and the
// service declaration are plain ESM JavaScript, so "building" is copying:
// the artifact imports ./service.mjs and reads index.html from its own
// directory, so all three files must sit together in dist/.
import { copyFileSync, mkdirSync } from "node:fs";
import path from "node:path";

const outDir = path.resolve("dist");
mkdirSync(outDir, { recursive: true });
for (const file of ["server.mjs", "service.mjs", "index.html"]) {
  copyFileSync(file, path.join(outDir, file));
}
console.log("built dist/ (server.mjs, service.mjs, index.html)");
