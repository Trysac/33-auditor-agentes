// S5 T4 (G11, G12): static build output and safe rendering rules.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const panel = fileURLToPath(new URL("..", import.meta.url));

function build(): string {
  const out = mkdtempSync(join(tmpdir(), "agent-auditor-panel-"));
  execFileSync(process.execPath, [join(panel, "build.mjs"), out], { stdio: "pipe" });
  return out;
}

test("build writes the static files", () => {
  const out = build();
  try {
    assert.deepEqual(readdirSync(out).sort(), [
      "index.html",
      "main.js",
      "registry.js",
      "registry.json",
    ]);
    assert.equal(
      readFileSync(join(out, "registry.json"), "utf8"),
      readFileSync(join(panel, "sample", "registry.json"), "utf8"),
    );
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
});

test("built scripts are plain JavaScript", () => {
  const out = build();
  try {
    for (const f of ["main.js", "registry.js"]) {
      const js = readFileSync(join(out, f), "utf8");
      assert.doesNotMatch(js, /\.ts["']/, `${f} still imports .ts`);
      assert.doesNotMatch(js, /^\s*(export\s+)?(type|interface)\s/m, `${f} keeps a type`);
      assert.doesNotMatch(js, /\):\s*(string|number|boolean|void|Entry|Registry)\b/, f);
      execFileSync(process.execPath, ["--check", join(out, f)], { stdio: "pipe" });
    }
    assert.match(readFileSync(join(out, "main.js"), "utf8"), /from "\.\/registry\.js"/);
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
});

test("index.html has a strict CSP, a file input and loads main.js", () => {
  const html = readFileSync(join(panel, "index.html"), "utf8");
  assert.match(html, /http-equiv="Content-Security-Policy"/);
  assert.match(html, /default-src 'self'/);
  assert.match(html, /<input[^>]+type="file"/);
  assert.match(html, /<script type="module" src="\.\/main\.js"><\/script>/);
});

test("main.ts never writes data through innerHTML", () => {
  const src = readFileSync(join(panel, "src", "main.ts"), "utf8");
  assert.doesNotMatch(src, /innerHTML|outerHTML|insertAdjacentHTML|document\.write/);
  assert.match(src, /textContent/);
  assert.match(src, /fetch\("\.\/registry\.json"/);
});
