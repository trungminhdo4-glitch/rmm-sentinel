// test-diff-allowlist.mjs — tests for allowlist policy, inventory baseline diff,
// contextual FP reduction, and CLI integration (offline, node:test).
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  AllowlistError,
  MAX_ALLOWLIST_BYTES,
  applyAllowlistToSignals,
  evaluateToolAuthorization,
  loadAllowlist,
  pathMatchesPolicy,
  validateAllowlist,
} from "../src/allowlist.mjs";
import { loadCatalog } from "../src/catalog.mjs";
import { DiffError, MAX_SNAPSHOT_BYTES, diffFailsOn, diffInventories, loadSnapshot, validateSnapshot } from "../src/diff.mjs";
import { renderDiffText } from "../src/report.mjs";
import { evaluateSignals } from "../src/signals.mjs";
import { main } from "../rmm-sentinel.mjs";

const catalog = loadCatalog("test/fixtures/catalog-mini.json");
const MINI = "test/fixtures/catalog-mini.json";

test("validateAllowlist accepts valid policies and rejects malformed documents", () => {
  const valid = {
    schema: "rmm-sentinel-allowlist/1",
    allowed: [
      {
        tool_id: "synthrmm",
        reason: "Corporate standard",
        paths: ["D:\\CorpTools\\SynthRMM\\*"],
        services: ["SynthRMM*"],
        allow_wrappers: false,
      },
    ],
  };
  assert.deepEqual(validateAllowlist(valid), []);

  assert.ok(validateAllowlist(null).length > 0);
  assert.ok(validateAllowlist({ schema: "wrong/1", allowed: [] }).length > 0);
  assert.ok(validateAllowlist({ schema: "rmm-sentinel-allowlist/1", allowed: "nope" }).length > 0);
  assert.ok(validateAllowlist({
    schema: "rmm-sentinel-allowlist/1",
    allowed: [
      { tool_id: "synthrmm", unknown_key: true },
      { tool_id: "synthrmm" },
      { tool_id: "BAD_ID!", paths: [""], services: 123, allow_wrappers: "yes", reason: 42 },
    ],
  }).length >= 6);
});

test("loadAllowlist fails closed on missing, invalid JSON, or invalid schema files", () => {
  const dir = mkdtempSync(join(tmpdir(), "rmm-allow-"));
  try {
    assert.throws(() => loadAllowlist(join(dir, "missing.json")), AllowlistError);
    const badJson = join(dir, "bad.json");
    writeFileSync(badJson, "{bad");
    assert.throws(() => loadAllowlist(badJson), AllowlistError);
    const badSchema = join(dir, "schema.json");
    writeFileSync(badSchema, JSON.stringify({ schema: "nope", allowed: [] }));
    assert.throws(() => loadAllowlist(badSchema), AllowlistError);
    assert.equal(MAX_ALLOWLIST_BYTES, 32 * 1024 * 1024);
    assert.throws(() => loadAllowlist(badSchema, 8), (err) => err instanceof AllowlistError && /exceeds maximum size/.test(err.message));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("pathMatchesPolicy enforces directory boundaries and resists traversal", () => {
  assert.equal(pathMatchesPolicy("D:\\CorpTools\\SynthRMM\\SynthRMM.exe", ["D:\\CorpTools\\SynthRMM\\*"]), true);
  assert.equal(pathMatchesPolicy("D:\\CorpTools\\SynthRMM\\sub\\a.exe", ["D:\\CorpTools\\SynthRMM\\"]), true);
  assert.equal(pathMatchesPolicy("D:\\CorpTools\\SynthRMMEvil\\a.exe", ["D:\\CorpTools\\SynthRMM\\*"]), false);
  assert.equal(
    pathMatchesPolicy("D:\\CorpTools\\SynthRMM\\..\\..\\Temp\\SynthRMM.exe", ["D:\\CorpTools\\SynthRMM\\*"]),
    false,
  );
  assert.equal(
    pathMatchesPolicy("C:\\Users\\Alice\\AppData\\Roaming\\SynthRMM\\a.exe", ["C:\\Users\\*\\AppData\\Roaming\\SynthRMM\\*"]),
    true,
  );
  assert.equal(
    pathMatchesPolicy("C:\\Users\\Public\\AppData\\Roaming\\SynthRMM\\a.exe", ["C:\\Users\\*\\AppData\\Roaming\\SynthRMM\\*"]),
    false,
  );
});

test("applyAllowlistToSignals suppresses approved custom paths while keeping Temp and wrapper alerts", () => {
  const allowlist = {
    schema: "rmm-sentinel-allowlist/1",
    allowed: [
      {
        tool_id: "synthrmm",
        reason: "Approved IT helpdesk tool in D:\\CorpTools",
        paths: ["D:\\CorpTools\\SynthRMM\\*"],
        services: ["SynthRMM"],
        allow_wrappers: false,
      },
    ],
  };

  // Approved custom directory: RS-SIG-001 and RS-SIG-004 are suppressed cleanly
  const compliantInv = [
    {
      tool_id: "synthrmm",
      tool_name: "SynthRMM",
      evidence: [
        { kind: "service", detail: "service SynthRMM", path: "D:\\CorpTools\\SynthRMM\\SynthRMM.exe", service: "SynthRMM" },
        { kind: "uninstall", detail: "uninstall SynthRMM", path: "D:\\CorpTools\\SynthRMM\\" },
      ],
    },
  ];
  const rawCompliant = evaluateSignals(catalog, compliantInv);
  assert.ok(rawCompliant.some((s) => s.rule_id === "RS-SIG-001"));
  assert.ok(rawCompliant.some((s) => s.rule_id === "RS-SIG-004"));

  const reduced = applyAllowlistToSignals(rawCompliant, compliantInv, allowlist);
  assert.equal(reduced.signals.length, 0);
  assert.equal(reduced.suppressed.length, 2);
  assert.equal(reduced.suppressed[0].suppressed_by, "synthrmm");

  // Same approved tool suddenly running from %TEMP% via powershell.exe -> MUST NOT be suppressed!
  const abusedInv = [
    {
      tool_id: "synthrmm",
      tool_name: "SynthRMM",
      evidence: [
        {
          kind: "process",
          detail: "process powershell.exe launches C:\\Users\\Alice\\AppData\\Local\\Temp\\SynthRMM.exe (via powershell.exe)",
          path: "C:\\Users\\Alice\\AppData\\Local\\Temp\\SynthRMM.exe",
          wrapper: "powershell.exe",
        },
      ],
    },
  ];
  const rawAbused = evaluateSignals(catalog, abusedInv);
  const abusedRes = applyAllowlistToSignals(rawAbused, abusedInv, allowlist);
  assert.ok(abusedRes.signals.some((s) => s.rule_id === "RS-SIG-002"));
  assert.ok(abusedRes.signals.some((s) => s.rule_id === "RS-SIG-006"));
  assert.equal(abusedRes.suppressed.length, 0);

  const auth = evaluateToolAuthorization(abusedInv[0], allowlist);
  assert.equal(auth.authorized, false);
  assert.ok(auth.violations.length >= 2);
});

test("diffInventories detects added, removed, changed tools, path/wrapper drift, and risk escalations", () => {
  const allowlist = {
    schema: "rmm-sentinel-allowlist/1",
    allowed: [
      {
        tool_id: "synthrmm",
        reason: "Approved IT tool",
        paths: ["C:\\Program Files\\SynthRMM\\*"],
        services: ["SynthRMM"],
        allow_wrappers: false,
      },
    ],
  };

  const baseline = {
    inventory: [
      {
        tool_id: "synthrmm",
        tool_name: "SynthRMM",
        evidence: [
          { kind: "service", detail: "service SynthRMM via C:\\Program Files\\SynthRMM\\SynthRMM.exe (Running)", path: "C:\\Program Files\\SynthRMM\\SynthRMM.exe", service: "SynthRMM" },
        ],
      },
    ],
  };

  const current = {
    inventory: [
      {
        tool_id: "synthrmm",
        tool_name: "SynthRMM",
        evidence: [
          { kind: "service", detail: "service SynthRMM via C:\\Program Files\\SynthRMM\\SynthRMM.exe (Running)", path: "C:\\Program Files\\SynthRMM\\SynthRMM.exe", service: "SynthRMM" },
          { kind: "process", detail: "process powershell.exe launches C:\\Users\\Public\\SynthRMM.exe (via powershell.exe)", path: "C:\\Users\\Public\\SynthRMM.exe", wrapper: "powershell.exe" },
        ],
      },
      {
        tool_id: "quickrmm",
        tool_name: "QuickRMM",
        evidence: [
          { kind: "process", detail: "process quickrmm_agent.exe at C:\\Temp\\quickrmm_agent.exe", path: "C:\\Temp\\quickrmm_agent.exe" },
        ],
      },
    ],
  };

  const diff = diffInventories(baseline, current, { catalog, allowlist });
  assert.equal(diff.summary.added_tools, 1);
  assert.equal(diff.summary.removed_tools, 0);
  assert.equal(diff.summary.changed_tools, 1);
  assert.equal(diff.summary.risk_escalations, 2);
  assert.equal(diff.summary.highest_new_severity, "high");

  const added = diff.added_tools[0];
  assert.equal(added.tool_id, "quickrmm");
  assert.equal(added.authorized, false);

  const changed = diff.changed_tools[0];
  assert.equal(changed.tool_id, "synthrmm");
  assert.equal(changed.escalated, true);
  assert.deepEqual(changed.path_changes.added, ["C:\\Users\\Public\\SynthRMM.exe"]);
  assert.deepEqual(changed.wrapper_changes.added, ["powershell.exe"]);

  const highFails = diffFailsOn(diff, "high");
  assert.ok(highFails.length >= 2);

  const text = renderDiffText({ version: "0.1.0", ...diff });
  assert.match(text, /Risk escalations:/);
  assert.match(text, /UNAUTHORIZED/);
  assert.match(text, /wrapper: powershell\.exe/);
});

test("diffInventories handles identical snapshots and removed tools cleanly", () => {
  const snap = {
    inventory: [
      {
        tool_id: "synthrmm",
        tool_name: "SynthRMM",
        evidence: [{ kind: "process", detail: "process SynthRMM.exe", path: "C:\\Program Files\\SynthRMM\\SynthRMM.exe" }],
      },
    ],
  };
  const same = diffInventories(snap, snap, { catalog });
  assert.equal(same.summary.changed_tools, 0);
  assert.equal(same.summary.unchanged_tools, 1);
  assert.equal(same.summary.risk_escalations, 0);
  assert.match(renderDiffText({ version: "0.1.0", ...same }), /No inventory changes detected/);

  const removed = diffInventories(snap, { inventory: [] }, { catalog });
  assert.equal(removed.summary.removed_tools, 1);
  assert.match(renderDiffText({ version: "0.1.0", ...removed }), /Removed RMM tools:/);
});

test("validateSnapshot and loadSnapshot fail closed on bad inputs", () => {
  assert.ok(validateSnapshot(null).length > 0);
  assert.ok(validateSnapshot({ inventory: "bad" }).length > 0);
  assert.ok(validateSnapshot({ inventory: [{ tool_id: "", evidence: "bad" }] }).length >= 2);

  const dir = mkdtempSync(join(tmpdir(), "rmm-snap-"));
  try {
    assert.throws(() => loadSnapshot(join(dir, "nope.json")), DiffError);
    const bad = join(dir, "bad.json");
    writeFileSync(bad, "not-json");
    assert.throws(() => loadSnapshot(bad), DiffError);
    assert.equal(MAX_SNAPSHOT_BYTES, 32 * 1024 * 1024);
    assert.throws(() => loadSnapshot(bad, 4), (err) => err instanceof DiffError && /exceeds maximum size/.test(err.message));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("CLI diff and --allowlist work end-to-end with exit codes 0, 1, and 2", (t) => {
  const dir = mkdtempSync(join(tmpdir(), "rmm-diff-cli-"));
  const basePath = join(dir, "baseline.json");
  const currPath = join(dir, "current.json");
  const allowPath = join(dir, "allowlist.json");
  const outPath = join(dir, "diff-report.json");
  try {
    writeFileSync(basePath, JSON.stringify({
      schema_version: "1.0",
      inventory: [
        {
          tool_id: "synthrmm",
          tool_name: "SynthRMM",
          evidence: [{ kind: "service", detail: "service SynthRMM", path: "D:\\Corp\\SynthRMM\\SynthRMM.exe", service: "SynthRMM" }],
        },
      ],
    }));
    writeFileSync(currPath, JSON.stringify({
      schema_version: "1.0",
      inventory: [
        {
          tool_id: "synthrmm",
          tool_name: "SynthRMM",
          evidence: [{ kind: "service", detail: "service SynthRMM", path: "D:\\Corp\\SynthRMM\\SynthRMM.exe", service: "SynthRMM" }],
        },
        {
          tool_id: "quickrmm",
          tool_name: "QuickRMM",
          evidence: [{ kind: "process", detail: "process quickrmm_agent.exe", path: "C:\\Users\\Public\\quickrmm_agent.exe" }],
        },
      ],
    }));
    writeFileSync(allowPath, JSON.stringify({
      schema: "rmm-sentinel-allowlist/1",
      allowed: [{ tool_id: "synthrmm", paths: ["D:\\Corp\\SynthRMM\\*"], services: ["SynthRMM"] }],
    }));

    const stdout = t.mock.method(process.stdout, "write", () => true);
    const stderr = t.mock.method(process.stderr, "write", () => true);

    // Identical baseline vs baseline -> exit 0
    assert.equal(main(["diff", basePath, basePath, "--catalog", MINI, "--allowlist", allowPath], { windows: false }), 0);

    // Escalation in current -> exit 1, JSON written via --out
    assert.equal(
      main(["diff", basePath, currPath, "--catalog", MINI, "--allowlist", allowPath, "--format", "json", "--out", outPath], { windows: false }),
      1,
    );
    const written = JSON.parse(readFileSync(outPath, "utf8"));
    assert.equal(written.summary.added_tools, 1);
    assert.equal(written.summary.suppressed_signals, 1);
    assert.equal(written.failing_count >= 1, true);

    // signals --allowlist suppresses approved custom dir -> exit 0
    const probe = (id) => ({
      ok: true,
      stdout: id === "service-list"
        ? '"Name","DisplayName","PathName","State","StartMode"\n"SynthRMM","SynthRMM","D:\\Corp\\SynthRMM\\SynthRMM.exe","Running","Auto"\n'
        : "",
    });
    assert.equal(
      main(["signals", "--catalog", MINI, "--allowlist", allowPath, "--fail-on", "medium", "--format", "json"], { windows: true, probe }),
      0,
    );
    const sigReport = JSON.parse(stdout.mock.calls.at(-1).arguments[0]);
    assert.equal(sigReport.signals.length, 0);
    assert.equal(sigReport.suppressed_signals.length, 1);

    // Usage errors -> exit 2
    assert.equal(main(["diff", basePath, "--catalog", MINI], { windows: false }), 2);
    assert.equal(main(["tools", "--allowlist", allowPath], { windows: false }), 2);
    assert.ok(stderr.mock.callCount() >= 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
