// test-signals.mjs — signal-rule tests: every rule gets a matching AND a
// non-matching sample (PR rule: no signal rule without both).
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  DEFAULT_MANY_FAMILIES_THRESHOLD,
  evaluateSignals,
  failsOn,
  SIGNAL_RULES,
} from "../src/signals.mjs";
import { loadCatalog } from "../src/catalog.mjs";

const catalog = loadCatalog("test/fixtures/catalog-mini.json");

function inv(toolId, evidence) {
  const tool = catalog.tools.find((t) => t.id === toolId);
  return [{ tool_id: toolId, tool_name: tool.name, evidence }];
}

test("every rule is documented with why and falsepositives", () => {
  for (const rule of SIGNAL_RULES) {
    assert.ok(rule.id.startsWith("RS-SIG-"));
    assert.ok(["info", "low", "medium", "high"].includes(rule.severity));
    assert.ok(rule.title.length > 10);
    assert.ok(rule.why.length > 20);
    assert.ok(rule.falsepositives.length > 0);
  }
});

test("RS-SIG-001: service binary outside typical locations is flagged", () => {
  const findings = evaluateSignals(
    catalog,
    inv("synthrmm", [{ kind: "service", detail: "service SynthRMM (Running)", path: "C:\\Custom\\SynthRMM\\SynthRMM.exe" }]),
  );
  const hit = findings.find((f) => f.rule_id === "RS-SIG-001");
  assert.ok(hit, JSON.stringify(findings));
  assert.equal(hit.severity, "medium");
  assert.equal(hit.tool_id, "synthrmm");
});

test("RS-SIG-001: service binary in typical location is not flagged", () => {
  const findings = evaluateSignals(
    catalog,
    inv("synthrmm", [{ kind: "service", detail: "service SynthRMM (Running)", path: "C:\\Program Files\\SynthRMM\\SynthRMM.exe" }]),
  );
  assert.ok(!findings.some((f) => f.rule_id === "RS-SIG-001"));
});

test("RS-SIG-002: process in a user-writable path is flagged high", () => {
  const findings = evaluateSignals(
    catalog,
    inv("quickrmm", [{ kind: "process", detail: "process quickrmm_agent.exe", path: "C:\\Users\\a\\Downloads\\quickrmm_agent.exe" }]),
  );
  const hit = findings.find((f) => f.rule_id === "RS-SIG-002");
  assert.ok(hit);
  assert.equal(hit.severity, "high");
});

test("RS-SIG-002: process in ProgramData tool dir is not flagged", () => {
  const findings = evaluateSignals(
    catalog,
    inv("quickrmm", [{ kind: "process", detail: "process quickrmm_agent.exe", path: "C:\\ProgramData\\QuickRMM\\quickrmm_agent.exe" }]),
  );
  assert.ok(!findings.some((f) => f.rule_id === "RS-SIG-002"));
});

test("RS-SIG-003: service whose binary is not catalogued is flagged", () => {
  const findings = evaluateSignals(
    catalog,
    inv("synthrmm", [{ kind: "service", detail: "service SynthRMM (Running)", path: "C:\\Program Files\\SynthRMM\\renamed_helper.exe" }]),
  );
  const hit = findings.find((f) => f.rule_id === "RS-SIG-003");
  assert.ok(hit);
  assert.equal(hit.severity, "medium");
});

test("RS-SIG-003: catalogued service binary is not flagged", () => {
  const findings = evaluateSignals(
    catalog,
    inv("synthrmm", [{ kind: "service", detail: "service SynthRMM (Running)", path: "C:\\Program Files\\SynthRMM\\SynthRMM.exe" }]),
  );
  assert.ok(!findings.some((f) => f.rule_id === "RS-SIG-003"));
});

test("RS-SIG-004: uninstall location outside documented dirs is flagged low", () => {
  const findings = evaluateSignals(
    catalog,
    inv("synthrmm", [{ kind: "uninstall", detail: "uninstall entry SynthRMM", path: "C:\\Custom\\Roaming\\" }]),
  );
  const hit = findings.find((f) => f.rule_id === "RS-SIG-004");
  assert.ok(hit);
  assert.equal(hit.severity, "low");
});

test("RS-SIG-004: uninstall inside documented dirs is not flagged", () => {
  const findings = evaluateSignals(
    catalog,
    inv("synthrmm", [{ kind: "uninstall", detail: "uninstall entry SynthRMM", path: "C:\\Program Files\\SynthRMM\\" }]),
  );
  assert.ok(!findings.some((f) => f.rule_id === "RS-SIG-004"));
});

test("RS-SIG-004: uninstall without a location raises nothing", () => {
  const findings = evaluateSignals(
    catalog,
    inv("synthrmm", [{ kind: "uninstall", detail: "uninstall entry SynthRMM", path: null }]),
  );
  assert.ok(!findings.some((f) => f.rule_id === "RS-SIG-004"));
});

test("RS-SIG-005: many families are flagged info at the default threshold", () => {
  assert.equal(DEFAULT_MANY_FAMILIES_THRESHOLD, 4);
  const catalog2 = { ...catalog, tools: [] };
  for (let i = 0; i < 4; i++) {
    catalog2.tools.push({ id: `tool${i}`, name: `Tool${i}`, artifacts: {} });
  }
  const inventory = catalog2.tools.map((t) => ({ tool_id: t.id, tool_name: t.name, evidence: [{ kind: "process", detail: "process x.exe" }] }));
  const findings = evaluateSignals(catalog2, inventory);
  const hit = findings.find((f) => f.rule_id === "RS-SIG-005");
  assert.ok(hit);
  assert.equal(hit.severity, "info");
});

test("RS-SIG-005: below threshold raises nothing", () => {
  const catalog2 = { ...catalog, tools: [{ id: "a", name: "A", artifacts: {} }] };
  const inventory = [{ tool_id: "a", tool_name: "A", evidence: [{ kind: "process", detail: "process x.exe" }] }];
  const findings = evaluateSignals(catalog2, inventory);
  assert.ok(!findings.some((f) => f.rule_id === "RS-SIG-005"));
});

test("RS-SIG-005 threshold is configurable", () => {
  const catalog2 = { ...catalog, tools: [{ id: "a", name: "A", artifacts: {} }, { id: "b", name: "B", artifacts: {} }] };
  const inventory = catalog2.tools.map((t) => ({ tool_id: t.id, tool_name: t.name, evidence: [] }));
  const findings = evaluateSignals(catalog2, inventory, { manyFamiliesThreshold: 2 });
  assert.ok(findings.some((f) => f.rule_id === "RS-SIG-005"));
});

test("findings are sorted high before info", () => {
  const catalog2 = { ...catalog, tools: [] };
  for (let i = 0; i < 5; i++) catalog2.tools.push({ id: `t${i}`, name: `T${i}`, artifacts: {} });
  const inventory = catalog2.tools.map((t) => ({
    tool_id: t.id,
    tool_name: t.name,
    evidence: [{ kind: "process", detail: "process x.exe at C:\\Users\\a\\Downloads\\x.exe" }],
  }));
  const findings = evaluateSignals(catalog2, inventory);
  const severities = findings.map((f) => f.severity);
  const firstInfo = severities.indexOf("info");
  assert.ok(severities.slice(0, firstInfo).every((s) => s === "high" || s === "medium" || s === "low"));
});

test("failsOn filters by severity order", () => {
  const findings = [
    { rule_id: "RS-SIG-002", severity: "high" },
    { rule_id: "RS-SIG-001", severity: "medium" },
    { rule_id: "RS-SIG-004", severity: "low" },
  ];
  assert.equal(failsOn(findings, "high").length, 1);
  assert.equal(failsOn(findings, "medium").length, 2);
  assert.equal(failsOn(findings, "low").length, 3);
  assert.equal(failsOn(findings, "info").length, 3);
});

test("real catalog: install_paths anchors RS-SIG-001 and RS-SIG-004 without typical_dirs", () => {
  const realCatalog = loadCatalog("data/rmm-catalog.json");
  const remotePc = realCatalog.tools.find((t) => (t.artifacts?.install_paths ?? []).some((p) => p.toLowerCase().includes("remotepc")));
  assert.ok(remotePc, "expected RemotePC entry with install_paths in data/rmm-catalog.json");

  const legitimate = evaluateSignals(realCatalog, [
    {
      tool_id: remotePc.id,
      tool_name: remotePc.name,
      evidence: [
        { kind: "service", detail: "service RemotePC", path: "C:\\Program Files (x86)\\RemotePC\\RPCService.exe" },
        { kind: "uninstall", detail: "uninstall RemotePC", path: "C:\\Program Files (x86)\\RemotePC\\" },
      ],
    },
  ]);
  assert.ok(!legitimate.some((f) => f.rule_id === "RS-SIG-001"), `unexpected RS-SIG-001 FP: ${JSON.stringify(legitimate)}`);
  assert.ok(!legitimate.some((f) => f.rule_id === "RS-SIG-004"), `unexpected RS-SIG-004 FP: ${JSON.stringify(legitimate)}`);

  // Prefix-collision bypass (RemotePCEvil) and custom directory must still trigger RS-SIG-001
  const suspicious = evaluateSignals(realCatalog, [
    {
      tool_id: remotePc.id,
      tool_name: remotePc.name,
      evidence: [
        { kind: "service", detail: "service RemotePC", path: "C:\\Program Files (x86)\\RemotePCEvil\\RPCService.exe" },
        { kind: "uninstall", detail: "uninstall RemotePC", path: "C:\\Custom\\NotRemotePC\\" },
      ],
    },
  ]);
  assert.ok(suspicious.some((f) => f.rule_id === "RS-SIG-001"), `expected RS-SIG-001 for prefix collision: ${JSON.stringify(suspicious)}`);
  assert.ok(suspicious.some((f) => f.rule_id === "RS-SIG-004"), `expected RS-SIG-004 for custom dir: ${JSON.stringify(suspicious)}`);
});

test("real catalog: rejects generic Windows roots and normalizes slashes / double backslashes", () => {
  const realCatalog = loadCatalog("data/rmm-catalog.json");
  for (const id of ["anydesk", "atera", "rustdesk"]) {
    const tool = realCatalog.tools.find((t) => t.id === id);
    assert.ok(tool, `expected ${id} in catalog`);
    const fn = evaluateSignals(realCatalog, [
      {
        tool_id: tool.id,
        tool_name: tool.name,
        evidence: [
          { kind: "service", detail: "evil service", path: "C:\\Program Files\\EvilDir\\evil.exe" },
        ],
      },
    ]);
    assert.ok(fn.some((f) => f.rule_id === "RS-SIG-001"), `${id}: generic Program Files root must not suppress RS-SIG-001`);
  }

  const ammyy = realCatalog.tools.find((t) => t.id === "ammyy-admin");
  assert.ok(ammyy, "expected ammyy-admin in catalog");
  const okBackslash = evaluateSignals(realCatalog, [
    { tool_id: ammyy.id, tool_name: ammyy.name, evidence: [{ kind: "service", detail: "ammyy", path: "C:\\ProgramData\\AMMYY\\AMMYY.exe" }] },
  ]);
  assert.ok(!okBackslash.some((f) => f.rule_id === "RS-SIG-001"), "ammyy double-backslash catalog pattern must match normal path");
  const okFwdSlash = evaluateSignals(realCatalog, [
    { tool_id: ammyy.id, tool_name: ammyy.name, evidence: [{ kind: "service", detail: "ammyy", path: "C:/ProgramData/AMMYY/AMMYY.exe" }] },
  ]);
  assert.ok(!okFwdSlash.some((f) => f.rule_id === "RS-SIG-001"), "forward-slash host path must normalize cleanly");
});

test("RS-SIG-001/002/004 resist path traversal, %TEMP%/$Recycle.Bin, and match real user-profile installs", () => {
  const realCatalog = loadCatalog("data/rmm-catalog.json");

  // Traversal out of a legitimate install path must still trigger RS-SIG-001 & RS-SIG-004
  const traversal = evaluateSignals(
    catalog,
    inv("synthrmm", [
      { kind: "service", detail: "svc", path: "C:\\Program Files\\SynthRMM\\..\\..\\Users\\Public\\SynthRMM.exe" },
      { kind: "uninstall", detail: "uninst", path: "C:\\Program Files\\SynthRMM\\..\\..\\Custom\\" },
    ]),
  );
  assert.ok(traversal.some((f) => f.rule_id === "RS-SIG-001"));
  assert.ok(traversal.some((f) => f.rule_id === "RS-SIG-004"));

  // RS-SIG-002 catches %TEMP%, %TMP%, and $Recycle.Bin
  for (const path of ["%TEMP%\\quickrmm_agent.exe", "%TMP%\\quickrmm_agent.exe", "C:\\$Recycle.Bin\\S-1-5-21-9\\quickrmm_agent.exe"]) {
    const sigs = evaluateSignals(catalog, inv("quickrmm", [{ kind: "process", detail: "proc", path }]));
    assert.ok(sigs.some((f) => f.rule_id === "RS-SIG-002"), `expected RS-SIG-002 for ${path}`);
  }

  // Real catalog: AnyDesk (%APPDATA%\AnyDesk\) and Mikogo (C:\Users\*\AppData\Roaming\Mikogo\*)
  const anydesk = realCatalog.tools.find((t) => t.id === "anydesk");
  const okAnydesk = evaluateSignals(realCatalog, [
    { tool_id: anydesk.id, tool_name: anydesk.name, evidence: [{ kind: "service", detail: "anydesk", path: "C:\\Users\\Alice\\AppData\\Roaming\\AnyDesk\\AnyDesk.exe" }] },
  ]);
  assert.ok(!okAnydesk.some((f) => f.rule_id === "RS-SIG-001"), `unexpected RS-SIG-001 for real %APPDATA% install: ${JSON.stringify(okAnydesk)}`);

  const publicAnydesk = evaluateSignals(realCatalog, [
    { tool_id: anydesk.id, tool_name: anydesk.name, evidence: [{ kind: "service", detail: "anydesk", path: "C:\\Users\\Public\\AppData\\Roaming\\AnyDesk\\AnyDesk.exe" }] },
  ]);
  assert.ok(publicAnydesk.some((f) => f.rule_id === "RS-SIG-001"), "C:\\Users\\Public must not match %APPDATA%");
});

test("RS-SIG-003 and RS-SIG-001 gate independently on catalogued processes and anchored install dirs", () => {
  const realCatalog = loadCatalog("data/rmm-catalog.json");

  // HelpWire has services + processes but NO install_paths -> hijacked binary must still trigger RS-SIG-003
  const helpwire = realCatalog.tools.find((t) => t.id === "helpwire");
  const hwHijack = evaluateSignals(realCatalog, [
    { tool_id: helpwire.id, tool_name: helpwire.name, evidence: [{ kind: "service", detail: "svc", path: "C:\\Custom\\hijacked.exe" }] },
  ]);
  assert.ok(hwHijack.some((f) => f.rule_id === "RS-SIG-003"), "RS-SIG-003 must fire even without install_paths");
  assert.ok(!hwHijack.some((f) => f.rule_id === "RS-SIG-001"), "RS-SIG-001 must not fire without anchored install dirs");

  // Borealis has services + install_paths but NO processes -> must not false-positive on RS-SIG-003
  const borealis = realCatalog.tools.find((t) => t.id === "borealis");
  const borealisLegit = evaluateSignals(realCatalog, [
    { tool_id: borealis.id, tool_name: borealis.name, evidence: [{ kind: "service", detail: "svc", path: "C:\\Borealis\\BorealisAgent.exe" }] },
  ]);
  assert.ok(!borealisLegit.some((f) => f.rule_id === "RS-SIG-003"), "RS-SIG-003 must not FP when tool has no catalogued processes");

  // Zoho Assist only has unanchored wildcard install_paths (*\ZA_Access.exe) -> must not guaranteed-FP RS-SIG-001
  const zoho = realCatalog.tools.find((t) => t.id === "zoho-assist");
  const zohoLegit = evaluateSignals(realCatalog, [
    { tool_id: zoho.id, tool_name: zoho.name, evidence: [{ kind: "service", detail: "svc", path: "C:\\Program Files (x86)\\ZohoMeeting\\ZA_Access.exe" }] },
  ]);
  assert.ok(!zohoLegit.some((f) => f.rule_id === "RS-SIG-001"), "RS-SIG-001 must not FP when no install_paths anchor a directory");

  // Custom catalog with typical_dirs only (no install_paths) must still evaluate RS-SIG-001 and RS-SIG-004
  const customCatalog = {
    ...catalog,
    tools: [{ id: "dirtool", name: "DirTool", artifacts: { typical_dirs: ["C:\\Program Files\\DirTool\\"], processes: ["dirtool.exe"] } }],
  };
  const customSigs = evaluateSignals(customCatalog, [
    {
      tool_id: "dirtool",
      tool_name: "DirTool",
      evidence: [
        { kind: "service", detail: "svc", path: "C:\\Custom\\dirtool.exe" },
        { kind: "uninstall", detail: "uninst", path: "C:\\Custom\\" },
      ],
    },
  ]);
  assert.ok(customSigs.some((f) => f.rule_id === "RS-SIG-001"));
  assert.ok(customSigs.some((f) => f.rule_id === "RS-SIG-004"));
});

test("RS-SIG-006: indirectly-launched RMM binary via wrapper is flagged high", () => {
  const findings = evaluateSignals(
    catalog,
    inv("quickrmm", [
      {
        kind: "process",
        detail: "process cmd.exe launches C:\\ProgramData\\QuickRMM\\quickrmm_agent.exe (via cmd.exe)",
        path: "C:\\ProgramData\\QuickRMM\\quickrmm_agent.exe",
        wrapper: "cmd.exe",
      },
    ]),
  );
  const hit = findings.find((f) => f.rule_id === "RS-SIG-006");
  assert.ok(hit, JSON.stringify(findings));
  assert.equal(hit.severity, "high");
  assert.equal(hit.wrapper, "cmd.exe");
});

test("RS-SIG-006: direct RMM launch without a wrapper is not flagged", () => {
  const findings = evaluateSignals(
    catalog,
    inv("quickrmm", [
      {
        kind: "process",
        detail: "process quickrmm_agent.exe at C:\\ProgramData\\QuickRMM\\quickrmm_agent.exe",
        path: "C:\\ProgramData\\QuickRMM\\quickrmm_agent.exe",
      },
    ]),
  );
  assert.ok(!findings.some((f) => f.rule_id === "RS-SIG-006"));
});
