// Static build for the panel (ADR 0009): strip TypeScript types with Node's built-in
// stripTypeScriptTypes, rewrite .ts imports to .js and copy the page and the sample registry.
// Usage: node build.mjs [OUT_DIR]   (default: dist)
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { stripTypeScriptTypes } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const out = resolve(process.argv[2] ?? join(here, "dist"));
mkdirSync(out, { recursive: true });

for (const name of ["registry", "main"]) {
  const ts = readFileSync(join(here, "src", `${name}.ts`), "utf8");
  const js = stripTypeScriptTypes(ts, { mode: "strip" })
    // Type-only import specifiers leave blank names behind; drop them.
    .replace(/^\s*type\s+\w+,?\s*$/gm, "")
    .replace(/from "(\.\/[^"]+)\.ts"/g, 'from "$1.js"');
  writeFileSync(join(out, `${name}.js`), js);
}
copyFileSync(join(here, "index.html"), join(out, "index.html"));
copyFileSync(join(here, "sample", "registry.json"), join(out, "registry.json"));
console.log(`panel built in ${out}`);
