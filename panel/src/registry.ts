// Registry model for the static panel (SPEC S5 G9, G10). Pure functions, no DOM.

export const SCHEMA = "agent-auditor.registry.v1";

export type Kind = "attack" | "sandbox";

export interface Entry {
  id: string;
  kind: Kind;
  passed: boolean;
  score: number | null;
  grade: string | null;
  outcome: string | null;
  server: string | null;
  findings: number | null;
  report_version: string | null;
}

export interface Registry {
  tool_version: string | null;
  entries: Entry[];
  skipped: string[];
}

export interface Filter {
  kind?: Kind;
  passed?: boolean;
  query?: string;
}

export interface Summary {
  total: number;
  passed: number;
  failed: number;
  meanScore: number | null;
}

type Obj = Record<string, unknown>;

function isObj(v: unknown): v is Obj {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function nullableString(e: Obj, field: string, at: string): string | null {
  const v = e[field];
  if (v === null || v === undefined) return null;
  if (typeof v !== "string") throw new Error(`${at}.${field} must be a string or null`);
  return v;
}

function nullableNumber(e: Obj, field: string, at: string): number | null {
  const v = e[field];
  if (v === null || v === undefined) return null;
  if (typeof v !== "number" || !Number.isFinite(v)) {
    throw new Error(`${at}.${field} must be a number or null`);
  }
  return v;
}

function parseEntry(raw: unknown, n: number): Entry {
  const at = `entries[${n}]`;
  if (!isObj(raw)) throw new Error(`${at} must be an object`);
  if (typeof raw.id !== "string") throw new Error(`${at}.id must be a string`);
  if (raw.kind !== "attack" && raw.kind !== "sandbox") {
    throw new Error(`${at}.kind must be "attack" or "sandbox"`);
  }
  if (typeof raw.passed !== "boolean") throw new Error(`${at}.passed must be a boolean`);
  return {
    id: raw.id,
    kind: raw.kind,
    passed: raw.passed,
    score: nullableNumber(raw, "score", at),
    grade: nullableString(raw, "grade", at),
    outcome: nullableString(raw, "outcome", at),
    server: nullableString(raw, "server", at),
    findings: nullableNumber(raw, "findings", at),
    report_version: nullableString(raw, "report_version", at),
  };
}

/** Validate parsed JSON as an agent-auditor.registry.v1 document; extra fields are ignored. */
export function parseRegistry(json: unknown): Registry {
  if (!isObj(json) || json.schema !== SCHEMA) {
    throw new Error(`schema must be "${SCHEMA}"`);
  }
  if (!Array.isArray(json.entries)) throw new Error("entries must be an array");
  const skipped = json.skipped === undefined ? [] : json.skipped;
  if (!Array.isArray(skipped) || skipped.some((s) => typeof s !== "string")) {
    throw new Error("skipped must be an array of strings");
  }
  return {
    tool_version: typeof json.tool_version === "string" ? json.tool_version : null,
    entries: json.entries.map(parseEntry),
    skipped: skipped as string[],
  };
}

function byId(a: Entry, b: Entry): number {
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

/** Failing first, then score ascending (null last), then id; returns a new array. */
export function sortEntries(entries: readonly Entry[]): Entry[] {
  return [...entries].sort((a, b) => {
    if (a.passed !== b.passed) return a.passed ? 1 : -1;
    if (a.score !== b.score) {
      if (a.score === null) return 1;
      if (b.score === null) return -1;
      return a.score - b.score;
    }
    return byId(a, b);
  });
}

/** Keep entries matching every given filter; the query matches id or server, any case. */
export function filterEntries(entries: readonly Entry[], f: Filter): Entry[] {
  const q = (f.query ?? "").trim().toLowerCase();
  return entries.filter(
    (e) =>
      (f.kind === undefined || e.kind === f.kind) &&
      (f.passed === undefined || e.passed === f.passed) &&
      (q === "" ||
        e.id.toLowerCase().includes(q) ||
        (e.server ?? "").toLowerCase().includes(q)),
  );
}

/** Counts and the rounded mean score of the entries that have one. */
export function summary(entries: readonly Entry[]): Summary {
  const scores = entries.flatMap((e) => (e.score === null ? [] : [e.score]));
  const passed = entries.filter((e) => e.passed).length;
  return {
    total: entries.length,
    passed,
    failed: entries.length - passed,
    meanScore:
      scores.length === 0 ? null : Math.round(scores.reduce((a, b) => a + b, 0) / scores.length),
  };
}

/** Same colors as the SVG badge; gray when there is no grade. */
export function gradeColor(grade: string | null): string {
  switch (grade) {
    case "A":
      return "#4c1";
    case "B":
      return "#97ca00";
    case "C":
      return "#dfb317";
    case "D":
      return "#fe7d37";
    case "F":
      return "#e05d44";
    default:
      return "#9f9f9f";
  }
}
