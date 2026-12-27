// allowlist.mjs — authorized RMM policy loader and contextual FP reducer (pure + read-only).
//
// An allowlist defines which catalogued RMM tools are approved in a given
// environment, optionally constrained by approved install paths, service names,
// and whether indirect command-wrapper launches are permitted.
//
// Schema: rmm-sentinel-allowlist/1. Fails closed on invalid JSON or schema
// errors (AllowlistError -> CLI exit 2). Never silently drops signals without
// recording them in `suppressed`.

import { readFileSync, statSync } from "node:fs";
import { expandWinVars, wildcardMatch } from "./parse.mjs";

export class AllowlistError extends Error {}

export const MAX_ALLOWLIST_BYTES = 32 * 1024 * 1024;

const TOOL_ID_RE = /^[a-z0-9][a-z0-9-]{0,63}$/;
const ALLOWED_ENTRY_KEYS = new Set(["tool_id", "reason", "paths", "services", "allow_wrappers"]);

function checkStringArray(field, value, problems) {
  if (!Array.isArray(value)) {
    problems.push(`${field}: must be an array of non-empty strings`);
    return;
  }
  for (const item of value) {
    if (typeof item !== "string" || item.trim() === "") {
      problems.push(`${field}: entries must be non-empty strings`);
    }
  }
}

/** Validate an allowlist document. Returns a list of problem strings (empty = valid). */
export function validateAllowlist(doc) {
  const problems = [];
  if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
    return ["allowlist must be a JSON object"];
  }
  if (doc.schema !== "rmm-sentinel-allowlist/1") {
    problems.push(`unsupported allowlist schema: ${JSON.stringify(doc.schema)}`);
  }
  if (!Array.isArray(doc.allowed)) {
    problems.push("allowlist.allowed must be an array");
    return problems;
  }
  const seen = new Set();
  for (let i = 0; i < doc.allowed.length; i++) {
    const entry = doc.allowed[i];
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      problems.push(`allowed[${i}]: must be an object`);
      continue;
    }
    for (const key of Object.keys(entry)) {
      if (!ALLOWED_ENTRY_KEYS.has(key)) {
        problems.push(`allowed[${i}]: unknown property '${key}'`);
      }
    }
    if (typeof entry.tool_id !== "string" || !TOOL_ID_RE.test(entry.tool_id)) {
      problems.push(`allowed[${i}].tool_id: invalid tool id ${JSON.stringify(entry.tool_id)}`);
    } else if (seen.has(entry.tool_id)) {
      problems.push(`allowed[${i}].tool_id: duplicate policy for '${entry.tool_id}'`);
    } else {
      seen.add(entry.tool_id);
    }
    if (entry.reason !== undefined && typeof entry.reason !== "string") {
      problems.push(`allowed[${i}].reason: must be a string`);
    }
    if (entry.paths !== undefined) {
      checkStringArray(`allowed[${i}].paths`, entry.paths, problems);
    }
    if (entry.services !== undefined) {
      checkStringArray(`allowed[${i}].services`, entry.services, problems);
    }
    if (entry.allow_wrappers !== undefined && typeof entry.allow_wrappers !== "boolean") {
      problems.push(`allowed[${i}].allow_wrappers: must be a boolean`);
    }
  }
  return problems;
}

/** Load and validate an allowlist JSON file from disk. Fails closed with AllowlistError. */
export function loadAllowlist(path, maxBytes = MAX_ALLOWLIST_BYTES) {
  let size;
  try {
    size = statSync(path).size;
  } catch (err) {
    throw new AllowlistError(`cannot read allowlist '${path}': ${err.message}`);
  }
  if (size > maxBytes) {
    throw new AllowlistError(`allowlist '${path}' exceeds maximum size of ${maxBytes} bytes (${size} bytes)`);
  }
  let raw;
  try {
    raw = readFileSync(path, "utf8");
  } catch (err) {
    throw new AllowlistError(`cannot read allowlist '${path}': ${err.message}`);
  }
  let doc;
  try {
    doc = JSON.parse(raw);
  } catch (err) {
    throw new AllowlistError(`allowlist '${path}' is not valid JSON: ${err.message}`);
  }
  const problems = validateAllowlist(doc);
  if (problems.length > 0) {
    throw new AllowlistError(`allowlist '${path}' failed validation: ${problems.slice(0, 10).join("; ")}`);
  }
  return doc;
}

function normalizeUserSegment(expanded) {
  const m = /^c:\\users\\([^\\]+)\\(.*)$/.exec(expanded);
  if (!m || m[1] === "public") return expanded;
  return `c:\\users\\<user>\\${m[2]}`;
}

/**
 * Check whether an observed Windows path satisfies at least one approved
 * policy path pattern. Supports directory prefixes (ending with '\' or '\*')
 * and wildcard patterns, after normalizing slashes, NT prefixes, env vars,
 * and collapsing '..' traversal segments.
 */
export function pathMatchesPolicy(observedPath, policyPaths) {
  if (!observedPath || !Array.isArray(policyPaths) || policyPaths.length === 0) return false;
  const expandedObs = expandWinVars(observedPath);
  const userNormObs = normalizeUserSegment(expandedObs);

  for (const rawPattern of policyPaths) {
    let pat = expandWinVars(rawPattern);
    if (pat.startsWith("c:\\users\\*\\")) {
      pat = "c:\\users\\<user>\\" + pat.slice("c:\\users\\*\\".length);
    }
    const candidate = pat.startsWith("c:\\users\\<user>\\") ? userNormObs : expandedObs;
    if (pat.endsWith("\\*")) {
      const dir = pat.slice(0, -2);
      if (candidate === dir || candidate.startsWith(`${dir}\\`)) return true;
    } else if (pat.endsWith("\\")) {
      const dir = pat.replace(/\\+$/, "");
      if (candidate === dir || candidate.startsWith(`${dir}\\`)) return true;
    } else if (pat.includes("*")) {
      if (wildcardMatch(pat, candidate)) return true;
    } else if (candidate === pat || candidate.startsWith(`${pat}\\`)) {
      return true;
    }
  }
  return false;
}

/**
 * Evaluate whether an inventory entry is authorized by `allowlist` and
 * compliant with its path, service, and wrapper constraints.
 */
export function evaluateToolAuthorization(entry, allowlist) {
  if (!allowlist) return { authorized: false, policy: null, violations: [] };
  const policy = allowlist.allowed.find((p) => p.tool_id === entry.tool_id) ?? null;
  if (!policy) return { authorized: false, policy: null, violations: ["tool is not in allowlist"] };

  const violations = [];
  for (const ev of entry.evidence ?? []) {
    if (ev.wrapper && !policy.allow_wrappers) {
      violations.push(`indirect launch via ${ev.wrapper} is not allowed by policy`);
    }
    if (policy.paths?.length && ev.path && !pathMatchesPolicy(ev.path, policy.paths)) {
      violations.push(`${ev.kind} path '${ev.path}' is outside allowed paths`);
    }
    if (
      ev.kind === "service" &&
      policy.services?.length &&
      ev.service &&
      !policy.services.some((s) => wildcardMatch(s, ev.service))
    ) {
      violations.push(`service '${ev.service}' is not in allowed services`);
    }
  }
  return {
    authorized: violations.length === 0,
    policy,
    violations,
  };
}

/**
 * Context-aware false-positive reduction: filter evaluated signals through an
 * allowlist policy while recording every suppressed signal for auditability.
 */
export function applyAllowlistToSignals(signals, inventory, allowlist, opts = {}) {
  if (!allowlist) return { signals: [...signals], suppressed: [] };
  const byTool = new Map(allowlist.allowed.map((p) => [p.tool_id, p]));
  const authByTool = new Map(
    (inventory ?? []).map((entry) => [entry.tool_id, evaluateToolAuthorization(entry, allowlist)]),
  );
  const threshold = Number.isInteger(opts.manyFamiliesThreshold) ? opts.manyFamiliesThreshold : 4;
  const active = [];
  const suppressed = [];

  for (const finding of signals) {
    if (finding.rule_id === "RS-SIG-005") {
      const unauthorizedCount = [...authByTool.values()].filter((a) => !a.authorized).length;
      if (unauthorizedCount < threshold) {
        suppressed.push({
          ...finding,
          suppressed_by: "allowlist",
          suppression_reason: `${unauthorizedCount} unauthorized tool family/families present (below threshold ${threshold})`,
        });
      } else {
        active.push(finding);
      }
      continue;
    }

    const policy = finding.tool_id ? byTool.get(finding.tool_id) : null;
    if (!policy) {
      active.push(finding);
      continue;
    }

    let suppress = false;
    if (finding.rule_id === "RS-SIG-006") {
      suppress = policy.allow_wrappers === true &&
        (!policy.paths?.length || (Boolean(finding.path) && pathMatchesPolicy(finding.path, policy.paths)));
    } else if (finding.rule_id === "RS-SIG-002") {
      // Never suppress user-writable execution unless explicitly covered by policy.paths.
      suppress = Boolean(policy.paths?.length && finding.path && pathMatchesPolicy(finding.path, policy.paths));
    } else if (finding.rule_id === "RS-SIG-001" || finding.rule_id === "RS-SIG-004") {
      suppress = policy.paths?.length
        ? Boolean(finding.path && pathMatchesPolicy(finding.path, policy.paths))
        : true;
    } else if (finding.rule_id === "RS-SIG-003") {
      const svcOk = Boolean(
        policy.services?.length &&
        finding.service &&
        policy.services.some((s) => wildcardMatch(s, finding.service)),
      );
      const pathOk = !policy.paths?.length || Boolean(finding.path && pathMatchesPolicy(finding.path, policy.paths));
      suppress = svcOk && pathOk;
    }

    if (suppress) {
      suppressed.push({
        ...finding,
        suppressed_by: policy.tool_id,
        suppression_reason: policy.reason ?? "approved by allowlist policy",
      });
    } else {
      active.push(finding);
    }
  }

  return { signals: active, suppressed };
}
