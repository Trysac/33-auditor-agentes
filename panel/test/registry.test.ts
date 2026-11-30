// S5 T4 (G9, G10): registry parsing, filtering, sorting and summary.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  filterEntries,
  gradeColor,
  parseRegistry,
  sortEntries,
  summary,
  type Entry,
} from "../src/registry.ts";

const golden = JSON.parse(
  readFileSync(fileURLToPath(new URL("../sample/registry.json", import.meta.url)), "utf8"),
);

function entry(over: Partial<Entry>): Entry {
  return {
    id: "x",
    kind: "attack",
    passed: true,
    score: 90,
    grade: "A",
    outcome: null,
    server: null,
    findings: 0,
    report_version: "0.5.0",
    ...over,
  };
}

test("parses the sample registry", () => {
  const r = parseRegistry(golden);
  assert.equal(r.entries.length, 3);
  assert.deepEqual(
    r.entries.map((e) => e.id),
    ["a-clean", "b-poisoned", "c-fetch-server"],
  );
  assert.deepEqual(r.skipped, ["notes.json"]);
  assert.equal(r.entries[2].server, "fetch");
});

test("ignores unknown extra fields", () => {
  const r = parseRegistry({ ...golden, extra: 1 });
  assert.equal(r.entries.length, 3);
});

test("rejects a wrong schema", () => {
  assert.throws(() => parseRegistry({ ...golden, schema: "other" }), /schema/);
  assert.throws(() => parseRegistry(null), /schema/);
  assert.throws(() => parseRegistry("text"), /schema/);
});

test("rejects missing or bad entries", () => {
  assert.throws(() => parseRegistry({ schema: "agent-auditor.registry.v1" }), /entries/);
  const bad = structuredClone(golden);
  bad.entries[1].id = 7;
  assert.throws(() => parseRegistry(bad), /entries\[1\]\.id/);
  const kind = structuredClone(golden);
  kind.entries[0].kind = "scan";
  assert.throws(() => parseRegistry(kind), /entries\[0\]\.kind/);
  const passed = structuredClone(golden);
  passed.entries[0].passed = "yes";
  assert.throws(() => parseRegistry(passed), /entries\[0\]\.passed/);
  const score = structuredClone(golden);
  score.entries[0].score = "100";
  assert.throws(() => parseRegistry(score), /entries\[0\]\.score/);
});

test("skipped defaults to an empty list", () => {
  const { skipped, ...rest } = golden;
  assert.deepEqual(parseRegistry(rest).skipped, []);
});

test("sorts failing first, then score ascending with null last, then id", () => {
  const sorted = sortEntries([
    entry({ id: "ok-90", score: 90 }),
    entry({ id: "sandbox-ok", kind: "sandbox", score: null, grade: null }),
    entry({ id: "fail-b", passed: false, score: 40 }),
    entry({ id: "fail-a", passed: false, score: 40 }),
    entry({ id: "ok-70", score: 70 }),
    entry({ id: "fail-null", passed: false, score: null }),
  ]);
  assert.deepEqual(
    sorted.map((e) => e.id),
    ["fail-a", "fail-b", "fail-null", "ok-70", "ok-90", "sandbox-ok"],
  );
});

test("sort does not mutate its input", () => {
  const input = [entry({ id: "b" }), entry({ id: "a" })];
  sortEntries(input);
  assert.deepEqual(
    input.map((e) => e.id),
    ["b", "a"],
  );
});

test("filters by kind, passed and query", () => {
  const all = parseRegistry(golden).entries;
  assert.equal(filterEntries(all, {}).length, 3);
  assert.deepEqual(
    filterEntries(all, { kind: "sandbox" }).map((e) => e.id),
    ["c-fetch-server"],
  );
  assert.deepEqual(
    filterEntries(all, { passed: false }).map((e) => e.id),
    ["b-poisoned"],
  );
  assert.deepEqual(
    filterEntries(all, { query: "POISON" }).map((e) => e.id),
    ["b-poisoned"],
  );
  assert.deepEqual(
    filterEntries(all, { query: "Fetch" }).map((e) => e.id),
    ["c-fetch-server"],
  );
  assert.deepEqual(filterEntries(all, { query: "zzz" }), []);
});

test("summary counts and mean attack score", () => {
  const all = parseRegistry(golden).entries;
  assert.deepEqual(summary(all), { total: 3, passed: 2, failed: 1, meanScore: 63 });
  assert.deepEqual(summary([]), { total: 0, passed: 0, failed: 0, meanScore: null });
  assert.equal(summary([entry({ kind: "sandbox", score: null })]).meanScore, null);
});

test("grade colors match the badge", () => {
  assert.equal(gradeColor("A"), "#4c1");
  assert.equal(gradeColor("B"), "#97ca00");
  assert.equal(gradeColor("C"), "#dfb317");
  assert.equal(gradeColor("D"), "#fe7d37");
  assert.equal(gradeColor("F"), "#e05d44");
  assert.equal(gradeColor(null), "#9f9f9f");
});
