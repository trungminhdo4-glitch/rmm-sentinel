// scan.mjs — run the read-only probes and build the RMM tool inventory.
//
// The scan never mutates the system: it only parses output of the probe
// allowlist (src/runner.mjs). Probe failures are recorded as warnings and
// the inventory states which probes were used - partial data is labelled,
// never silently presented as complete.

import { toolCount } from "./catalog.mjs";
import {
  clip,
  extractServiceExecutable,
  extractWrappedExecutable,
  ikey,
  parseCsv,
  parsePowerShellCsv,
  wildcardMatch,
  windowsBasename,
} from "./parse.mjs";

export const PROBE_IDS = ["process-list", "service-list", "uninstall-list", "task-list"];

/**
 * Run all probes through `runProbe` and collect raw probe results.
 * Returns { probes: { <probeId>: {ok, stdout, error} } , warnings: [...] }.
 */
export function collectProbes(runProbe) {
  const probes = {};
  const warnings = [];
  for (const id of PROBE_IDS) {
    const res = runProbe(id);
    probes[id] = { ok: res.ok, stdout: res.stdout, error: res.error };
    if (!res.ok) {
      warnings.push(`probe ${id} failed: ${res.error}`);
    }
  }
  return { probes, warnings };
}

/** Match a catalog value list against one observed value. */
function anyMatch(values, observed) {
  return values.some((v) => wildcardMatch(v, observed));
}

/**
 * Evaluate one catalog tool against the parsed probe data.
 * Returns an inventory entry {tool_id, tool_name, evidence[]} or null.
 * evidence items: {kind, detail} where kind in
 *   process | service | uninstall | scheduled-task
 */
export function matchTool(tool, data) {
  const artifacts = tool.artifacts ?? {};
  const evidence = [];

  for (const rec of data.processes) {
    const base = windowsBasename(rec.name);
    if (base && anyMatch(artifacts.processes ?? [], base)) {
      evidence.push({
        kind: "process",
        detail: `process ${clip(rec.name)}${rec.path ? ` at ${clip(rec.path)}` : " (path unavailable)"}`,
        path: rec.path || null,
      });
    } else if (rec.commandLine) {
      const wrapped = extractWrappedExecutable(rec.commandLine);
      if (wrapped) {
        const wrappedBase = windowsBasename(wrapped.executable);
        if (wrappedBase && anyMatch(artifacts.processes ?? [], wrappedBase)) {
          evidence.push({
            kind: "process",
            detail: `process ${clip(rec.name)} launches ${clip(wrapped.executable)} (via ${clip(wrapped.wrapper)})`,
            path: wrapped.executable,
            wrapper: wrapped.wrapper,
          });
        }
      }
    }
  }

  for (const rec of data.services) {
    const wrapped = extractWrappedExecutable(rec.pathname);
    const executable = wrapped ? wrapped.executable : extractServiceExecutable(rec.pathname);
    const base = windowsBasename(executable);
    if (anyMatch(artifacts.services ?? [], rec.name)) {
      const item = {
        kind: "service",
        detail: wrapped
          ? `service ${clip(rec.name)} via ${clip(wrapped.wrapper)} -> ${clip(executable)} (${clip(rec.state)})`
          : `service ${clip(rec.name)}${executable ? ` via ${clip(executable)}` : ""} (${clip(rec.state)})`,
        path: executable || null,
        service: rec.name,
      };
      if (wrapped) item.wrapper = wrapped.wrapper;
      evidence.push(item);
    } else if (base && anyMatch(artifacts.processes ?? [], base)) {
      const item = {
        kind: "service",
        detail: wrapped
          ? `service ${clip(rec.name)} launches ${clip(base)} via ${clip(wrapped.wrapper)} (${clip(rec.state)})`
          : `service ${clip(rec.name)} runs ${clip(base)} (${clip(rec.state)})`,
        path: executable,
        service: rec.name,
      };
      if (wrapped) item.wrapper = wrapped.wrapper;
      evidence.push(item);
    }
  }

  for (const rec of data.uninstalls) {
    const display = ikey(rec.display);
    if (
      display &&
      (display === ikey(tool.name) || anyMatch(artifacts.uninstall_key_names ?? [], rec.display))
    ) {
      evidence.push({
        kind: "uninstall",
        detail: `uninstall entry ${clip(rec.display)}${rec.location ? ` at ${clip(rec.location)}` : ""}`,
        path: rec.location || null,
      });
    }
  }

  for (const rec of data.tasks) {
    // schtasks TaskName is a task path like \\Microsoft\\Windows\\X\\Y;
    // catalog names may be patterns - compare the full path and the leaf.
    const leaf = rec.task.replace(/^\\+/, "").split("\\").pop() ?? "";
    const wrapped = rec.command ? extractWrappedExecutable(rec.command) : null;
    const taskExe = wrapped ? wrapped.executable : (rec.command ? extractServiceExecutable(rec.command) : "");
    const taskBase = windowsBasename(taskExe);
    if (anyMatch(artifacts.scheduled_tasks ?? [], leaf) || anyMatch(artifacts.scheduled_tasks ?? [], rec.task)) {
      const item = {
        kind: "scheduled-task",
        detail: wrapped
          ? `scheduled task ${clip(rec.task)} via ${clip(wrapped.wrapper)} -> ${clip(taskExe)} (${clip(rec.status)})`
          : `scheduled task ${clip(rec.task)} (${clip(rec.status)})`,
        path: taskExe || null,
      };
      if (wrapped) item.wrapper = wrapped.wrapper;
      evidence.push(item);
    } else if (taskBase && anyMatch(artifacts.processes ?? [], taskBase)) {
      const item = {
        kind: "scheduled-task",
        detail: wrapped
          ? `scheduled task ${clip(rec.task)} launches ${clip(taskBase)} via ${clip(wrapped.wrapper)} (${clip(rec.status)})`
          : `scheduled task ${clip(rec.task)} runs ${clip(taskBase)} (${clip(rec.status)})`,
        path: taskExe || null,
      };
      if (wrapped) item.wrapper = wrapped.wrapper;
      evidence.push(item);
    }
  }

  if (evidence.length === 0) return null;
  return { tool_id: tool.id, tool_name: tool.name, evidence };
}

/**
 * Build the inventory from probe output + catalog.
 * `catalog` is a validated catalog document.
 */
export function buildInventory(catalog, probeOut) {
  const data = {
    processes: [],
    services: [],
    uninstalls: [],
    tasks: [],
  };
  let skippedRows = 0;

  const pRes = parseCsv(probeOut["process-list"]?.stdout ?? "", { header: true });
  for (const row of pRes.rows) {
    if (row.length === 2 || row.length === 3) {
      if (row[0]) {
        data.processes.push({
          name: row[0],
          path: row[1] ?? "",
          commandLine: row[2] ?? "",
        });
      }
    } else {
      skippedRows++;
    }
  }
  skippedRows += pRes.skipped;

  const sRes = parsePowerShellCsv(probeOut["service-list"]?.stdout ?? "", [
    "name",
    "display",
    "pathname",
    "state",
    "startmode",
  ]);
  for (const rec of sRes.records) {
    if (rec.name) data.services.push(rec);
  }
  skippedRows += sRes.skipped;

  const uRes = parsePowerShellCsv(probeOut["uninstall-list"]?.stdout ?? "", ["display", "location"]);
  for (const rec of uRes.records) {
    if (rec.display) data.uninstalls.push(rec);
  }
  skippedRows += uRes.skipped;

  const tRes = parseCsv(probeOut["task-list"]?.stdout ?? "", { header: false });
  for (const row of tRes.rows) {
    // schtasks /nh CSV: TaskName, Next Run Time, Status (+possibly more)
    if (row.length >= 3) {
      data.tasks.push({
        task: row[0],
        next: row[1],
        status: row[2],
        command: row.length >= 9 ? row[8] : "",
      });
    } else {
      skippedRows++;
    }
  }
  skippedRows += tRes.skipped;

  const inventory = [];
  for (const tool of catalog.tools) {
    const entry = matchTool(tool, data);
    if (entry) inventory.push(entry);
  }
  inventory.sort((a, b) => (a.tool_id < b.tool_id ? -1 : a.tool_id > b.tool_id ? 1 : 0));

  return {
    inventory,
    probes_run: PROBE_IDS.filter((id) => probeOut[id]?.ok),
    probes_failed: PROBE_IDS.filter((id) => !probeOut[id]?.ok),
    warnings: probeOut.warnings ?? [],
    skipped_rows: skippedRows,
    catalog_tools: toolCount(catalog),
  };
}
