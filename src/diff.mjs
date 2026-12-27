// diff.mjs — deterministic baseline-to-current inventory diff and risk-escalation
// analyzer (pure + read-only).
//
// Compares two RMM-Sentinel JSON scan snapshots to surface:
//   - newly appeared RMM tools
//   - removed RMM tools
//   - changed install paths, services, processes, tasks, or wrapper launches
//   - signal changes and risk-level escalations (with optional allowlist policy)

import { readFileSync, statSync } from "node:fs";
import { applyAllowlistToSignals, evaluateToolAuthorization } from "./allowlist.mjs";
import { expandWinVars } from "./parse.mjs";
import { evaluateSignals } from "./signals.mjs";

export class DiffError extends Error {}

export const MAX_SNAPSHOT_BYTES = 32 * 1024 * 1024;

const SEVERITY_RANK = { none: -1, info: 0, low: 1, medium: 2, high: 3 };

function maxSeverity(signals) {
  let best = "none";
  for (const s of signals) {
    if ((SEVERITY_RANK[s.severity] ?? -1) > SEVERITY_RANK[best]) {
      best = s.severity;
    }
  }
  return best;
}

function evidenceKey(ev) {
  const normPath = ev.path ? expandWinVars(ev.path) : "";
  const normWrapper = (ev.wrapper ?? "").toLowerCase();
  const normService = (ev.service ?? "").toLowerCase();
  return `${ev.kind}|${normService}|${normPath}|${normWrapper}|${ev.detail ?? ""}`;
}

function signalKey(sig) {
  return `${sig.rule_id}|${sig.tool_id ?? ""}|${sig.detail ?? ""}`;
}

/** Validate a loaded scan snapshot document. Returns list of problems (empty = valid). */
export function validateSnapshot(doc) {
  const problems = [];
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    return ["snapshot must be a JSON object"];
  }
  if (!Array.isArray(doc.inventory)) {
    problems.push("snapshot.inventory must be an array");
    return problems;
  }
  for (let i = 0; i < doc.inventory.length; i++) {
    const entry = doc.inventory[i];
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      problems.push(`inventory[${i}]: must be an object`);
      continue;
    }
    if (typeof entry.tool_id !== "string" || entry.tool_id.trim() === "") {
      problems.push(`inventory[${i}].tool_id: must be a non-empty string`);
    }
    if (!Array.isArray(entry.evidence)) {
      problems.push(`inventory[${i}].evidence: must be an array`);
    }
  }
  return problems;
}

/** Load and validate a scan JSON snapshot from disk. Fails closed with DiffError. */
export function loadSnapshot(path, maxBytes = MAX_SNAPSHOT_BYTES) {
  let size;
  try {
    size = statSync(path).size;
  } catch (err) {
    throw new DiffError(`cannot read snapshot '${path}': ${err.message}`);
  }
  if (size > maxBytes) {
    throw new DiffError(`snapshot '${path}' exceeds maximum size of ${maxBytes} bytes (${size} bytes)`);
  }
  let raw;
  try {
    raw = readFileSync(path, "utf8");
  } catch (err) {
    throw new DiffError(`cannot read snapshot '${path}': ${err.message}`);
  }
  let doc;
  try {
    doc = JSON.parse(raw);
  } catch (err) {
    throw new DiffError(`snapshot '${path}' is not valid JSON: ${err.message}`);
  }
  const problems = validateSnapshot(doc);
  if (problems.length > 0) {
    throw new DiffError(`snapshot '${path}' failed validation: ${problems.slice(0, 10).join("; ")}`);
  }
  return doc;
}

function uniqueSorted(items) {
  return [...new Set(items.filter(Boolean))].sort();
}

function groupByTool(signals) {
  const map = new Map();
  for (const s of signals) {
    const key = s.tool_id ?? "__global__";
    if (!map.has(key)) map.set(key, []);
    map.get(key).push(s);
  }
  return map;
}

/**
 * Compare baseline and current inventory snapshots.
 * Pure and deterministic: output ordering is sorted by tool_id and severity.
 */
export function diffInventories(baselineDoc, currentDoc, opts = {}) {
  const baselineInv = baselineDoc.inventory ?? [];
  const currentInv = currentDoc.inventory ?? [];
  const baseById = new Map(baselineInv.map((e) => [e.tool_id, e]));
  const currById = new Map(currentInv.map((e) => [e.tool_id, e]));
  const allIds = uniqueSorted([...baseById.keys(), ...currById.keys()]);

  const signalOpts = { manyFamiliesThreshold: opts.manyFamiliesThreshold };
  const rawBaseSignals = opts.catalog ? evaluateSignals(opts.catalog, baselineInv, signalOpts) : [];
  const rawCurrSignals = opts.catalog ? evaluateSignals(opts.catalog, currentInv, signalOpts) : [];

  const basePolicy = applyAllowlistToSignals(rawBaseSignals, baselineInv, opts.allowlist, signalOpts);
  const currPolicy = applyAllowlistToSignals(rawCurrSignals, currentInv, opts.allowlist, signalOpts);

  const baseSigByTool = groupByTool(basePolicy.signals);
  const currSigByTool = groupByTool(currPolicy.signals);

  const baseSigKeys = new Set(basePolicy.signals.map(signalKey));
  const newSignals = currPolicy.signals.filter((s) => !baseSigKeys.has(signalKey(s)));

  const addedTools = [];
  const removedTools = [];
  const changedTools = [];
  const unchangedTools = [];
  const riskEscalations = [];

  for (const toolId of allIds) {
    const baseEntry = baseById.get(toolId);
    const currEntry = currById.get(toolId);
    const baseSigs = baseSigByTool.get(toolId) ?? [];
    const currSigs = currSigByTool.get(toolId) ?? [];
    const baseMax = maxSeverity(baseSigs);
    const currMax = maxSeverity(currSigs);

    if (!baseEntry && currEntry) {
      const auth = evaluateToolAuthorization(currEntry, opts.allowlist);
      const effectiveSev = opts.allowlist && !auth.authorized && SEVERITY_RANK[currMax] < SEVERITY_RANK.medium
        ? "medium"
        : currMax;
      addedTools.push({
        tool_id: toolId,
        tool_name: currEntry.tool_name ?? toolId,
        evidence: currEntry.evidence ?? [],
        authorized: opts.allowlist ? auth.authorized : null,
        policy_violations: auth.violations,
        signals: currSigs,
        max_severity: effectiveSev,
      });
      if (SEVERITY_RANK[effectiveSev] >= SEVERITY_RANK.info) {
        riskEscalations.push({
          tool_id: toolId,
          tool_name: currEntry.tool_name ?? toolId,
          from_severity: "none",
          to_severity: effectiveSev,
          reason: opts.allowlist && !auth.authorized
            ? `newly appeared unauthorized RMM tool (${auth.violations.join("; ")})`
            : `newly appeared RMM tool with ${effectiveSev} signal(s)`,
          signals: currSigs,
        });
      }
      continue;
    }

    if (baseEntry && !currEntry) {
      removedTools.push({
        tool_id: toolId,
        tool_name: baseEntry.tool_name ?? toolId,
        evidence: baseEntry.evidence ?? [],
      });
      continue;
    }

    // Present in both: compare evidence, paths, wrappers, signals, and policy compliance.
    const baseEvMap = new Map((baseEntry.evidence ?? []).map((ev) => [evidenceKey(ev), ev]));
    const currEvMap = new Map((currEntry.evidence ?? []).map((ev) => [evidenceKey(ev), ev]));
    const addedEvidence = [...currEvMap.entries()].filter(([k]) => !baseEvMap.has(k)).map(([, ev]) => ev);
    const removedEvidence = [...baseEvMap.entries()].filter(([k]) => !currEvMap.has(k)).map(([, ev]) => ev);

    const basePaths = new Set((baseEntry.evidence ?? []).map((ev) => ev.path ? expandWinVars(ev.path) : "").filter(Boolean));
    const currPaths = new Set((currEntry.evidence ?? []).map((ev) => ev.path ? expandWinVars(ev.path) : "").filter(Boolean));
    const addedPaths = uniqueSorted((currEntry.evidence ?? []).filter((ev) => ev.path && !basePaths.has(expandWinVars(ev.path))).map((ev) => ev.path));
    const removedPaths = uniqueSorted((baseEntry.evidence ?? []).filter((ev) => ev.path && !currPaths.has(expandWinVars(ev.path))).map((ev) => ev.path));

    const baseWrappers = new Set((baseEntry.evidence ?? []).map((ev) => ev.wrapper).filter(Boolean));
    const currWrappers = new Set((currEntry.evidence ?? []).map((ev) => ev.wrapper).filter(Boolean));
    const addedWrappers = uniqueSorted([...currWrappers].filter((w) => !baseWrappers.has(w)));
    const removedWrappers = uniqueSorted([...baseWrappers].filter((w) => !currWrappers.has(w)));

    const baseToolSigKeys = new Set(baseSigs.map(signalKey));
    const currToolSigKeys = new Set(currSigs.map(signalKey));
    const addedToolSigs = currSigs.filter((s) => !baseToolSigKeys.has(signalKey(s)));
    const removedToolSigs = baseSigs.filter((s) => !currToolSigKeys.has(signalKey(s)));

    const baseAuth = evaluateToolAuthorization(baseEntry, opts.allowlist);
    const currAuth = evaluateToolAuthorization(currEntry, opts.allowlist);
    const policyRegressed = Boolean(opts.allowlist && baseAuth.authorized && !currAuth.authorized);

    const effectiveCurrMax = policyRegressed && SEVERITY_RANK[currMax] < SEVERITY_RANK.medium
      ? "medium"
      : currMax;
    const escalated = SEVERITY_RANK[effectiveCurrMax] > SEVERITY_RANK[baseMax] || policyRegressed;

    const hasChange =
      addedEvidence.length > 0 ||
      removedEvidence.length > 0 ||
      addedToolSigs.length > 0 ||
      removedToolSigs.length > 0 ||
      policyRegressed;

    if (!hasChange) {
      unchangedTools.push(toolId);
      continue;
    }

    changedTools.push({
      tool_id: toolId,
      tool_name: currEntry.tool_name ?? baseEntry.tool_name ?? toolId,
      added_evidence: addedEvidence,
      removed_evidence: removedEvidence,
      path_changes: { added: addedPaths, removed: removedPaths },
      wrapper_changes: { added: addedWrappers, removed: removedWrappers },
      added_signals: addedToolSigs,
      removed_signals: removedToolSigs,
      baseline_max_severity: baseMax,
      current_max_severity: effectiveCurrMax,
      escalated,
      authorized: opts.allowlist ? currAuth.authorized : null,
      policy_violations: currAuth.violations,
    });

    if (escalated) {
      const reasons = [];
      if (addedPaths.length) reasons.push(`new path(s): ${addedPaths.join(", ")}`);
      if (addedWrappers.length) reasons.push(`new wrapper launch(es): ${addedWrappers.join(", ")}`);
      if (policyRegressed) reasons.push(`allowlist policy violated: ${currAuth.violations.join("; ")}`);
      if (!reasons.length && addedToolSigs.length) {
        reasons.push(`new signal(s): ${addedToolSigs.map((s) => s.rule_id).join(", ")}`);
      }
      riskEscalations.push({
        tool_id: toolId,
        tool_name: currEntry.tool_name ?? toolId,
        from_severity: baseMax,
        to_severity: effectiveCurrMax,
        reason: reasons.join("; "),
        signals: addedToolSigs,
      });
    }
  }

  // Sort escalations highest severity first, then tool_id.
  riskEscalations.sort(
    (a, b) =>
      (SEVERITY_RANK[b.to_severity] ?? -1) - (SEVERITY_RANK[a.to_severity] ?? -1) ||
      (a.tool_id < b.tool_id ? -1 : a.tool_id > b.tool_id ? 1 : 0),
  );

  const highestNew = maxSeverity([
    ...newSignals,
    ...riskEscalations.map((e) => ({ severity: e.to_severity })),
  ]);

  return {
    added_tools: addedTools,
    removed_tools: removedTools,
    changed_tools: changedTools,
    unchanged_tools: unchangedTools,
    risk_escalations: riskEscalations,
    new_signals: newSignals,
    suppressed_signals: currPolicy.suppressed,
    summary: {
      baseline_tools: baselineInv.length,
      current_tools: currentInv.length,
      added_tools: addedTools.length,
      removed_tools: removedTools.length,
      changed_tools: changedTools.length,
      unchanged_tools: unchangedTools.length,
      risk_escalations: riskEscalations.length,
      new_signals: newSignals.length,
      suppressed_signals: currPolicy.suppressed.length,
      highest_new_severity: highestNew,
    },
  };
}

/** Return diff risk items (new signals + risk escalations) at or above `failOn`. */
export function diffFailsOn(diffDoc, failOn = "high") {
  const min = SEVERITY_RANK[failOn] ?? SEVERITY_RANK.high;
  const hits = [];
  for (const esc of diffDoc.risk_escalations ?? []) {
    if ((SEVERITY_RANK[esc.to_severity] ?? -1) >= min) {
      hits.push({ kind: "escalation", severity: esc.to_severity, tool_id: esc.tool_id, detail: esc.reason });
    }
  }
  for (const sig of diffDoc.new_signals ?? []) {
    if ((SEVERITY_RANK[sig.severity] ?? -1) >= min) {
      hits.push({ kind: "signal", severity: sig.severity, tool_id: sig.tool_id, detail: `${sig.rule_id}: ${sig.detail}` });
    }
  }
  return hits;
}
