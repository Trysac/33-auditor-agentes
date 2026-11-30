// Panel UI (SPEC S5 G11, G12): renders a registry with textContent only, never as HTML.
import {
  filterEntries,
  gradeColor,
  parseRegistry,
  sortEntries,
  summary,
  type Entry,
  type Filter,
  type Registry,
} from "./registry.ts";

let current: Registry | null = null;

function el(id: string): HTMLElement {
  const node = document.getElementById(id);
  if (node === null) throw new Error(`missing #${id}`);
  return node;
}

function cell(row: HTMLTableRowElement, text: string): HTMLTableCellElement {
  const td = document.createElement("td");
  td.textContent = text;
  row.appendChild(td);
  return td;
}

function show(text: string): string {
  return text === "" ? "-" : text;
}

function readFilter(): Filter {
  const kind = (el("kind") as HTMLSelectElement).value;
  const status = (el("status") as HTMLSelectElement).value;
  const f: Filter = { query: (el("query") as HTMLInputElement).value };
  if (kind === "attack" || kind === "sandbox") f.kind = kind;
  if (status === "passed") f.passed = true;
  if (status === "failed") f.passed = false;
  return f;
}

function renderRows(entries: Entry[]): void {
  const body = el("rows");
  body.replaceChildren();
  for (const e of entries) {
    const row = document.createElement("tr");
    cell(row, e.id);
    cell(row, e.kind);
    cell(row, e.passed ? "pass" : "FAIL").className = e.passed ? "pass" : "fail";
    cell(row, e.score === null ? "-" : String(e.score));
    const g = cell(row, e.grade ?? "-");
    g.className = "grade";
    g.style.backgroundColor = gradeColor(e.grade);
    cell(row, show(e.server ?? ""));
    cell(row, show(e.outcome ?? ""));
    cell(row, e.findings === null ? "-" : String(e.findings));
    cell(row, show(e.report_version ?? ""));
    body.appendChild(row);
  }
  el("empty").hidden = entries.length > 0;
}

function render(): void {
  if (current === null) return;
  const s = summary(current.entries);
  el("summary").textContent =
    `${s.total} reports: ${s.passed} passed, ${s.failed} failed` +
    (s.meanScore === null ? "" : `, mean attack score ${s.meanScore}`);
  el("skipped").textContent =
    current.skipped.length === 0 ? "" : `Skipped files: ${current.skipped.join(", ")}`;
  renderRows(sortEntries(filterEntries(current.entries, readFilter())));
}

function load(json: unknown, source: string): void {
  try {
    current = parseRegistry(json);
    el("error").textContent = "";
    el("source").textContent = `Source: ${source}`;
    render();
  } catch (err) {
    el("error").textContent = `Cannot load ${source}: ${(err as Error).message}`;
  }
}

function init(): void {
  for (const id of ["kind", "status", "query"]) {
    el(id).addEventListener("input", render);
  }
  el("file").addEventListener("change", async (ev) => {
    const file = (ev.target as HTMLInputElement).files?.[0];
    if (file === undefined) return;
    try {
      load(JSON.parse(await file.text()), file.name);
    } catch (err) {
      el("error").textContent = `Cannot read ${file.name}: ${(err as Error).message}`;
    }
  });
  fetch("./registry.json")
    .then((r) => (r.ok ? r.json() : Promise.reject(new Error(`HTTP ${r.status}`))))
    .then((json) => load(json, "registry.json"))
    .catch(() => {
      el("error").textContent = "No registry.json next to the panel; open one with the file picker.";
    });
}

init();
