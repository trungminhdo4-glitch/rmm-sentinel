// test-eval-harness.mjs — reproducible detection evaluation harness over
// synthetic Windows host inventories against the real shipped 237-tool catalog.
//
// Measures and asserts exact Precision, Recall, FPR, FNR, and scan runtime across:
//   1. Benign enterprise hosts (including benign cmd/powershell/rundll32/conhost/wscript)
//   2. Authorized RMM tools in standard install locations
//   3. Authorized RMM tool in custom corporate path with --allowlist
//   4. Unauthorized RMM tools, user-writable paths, path traversal, renamed service binary
//   5. NTFS Alternate Data Streams (ADS)
//   6. Wrapper-launched RMM processes & services (cmd, powershell, pwsh, rundll32, wscript, cscript, mshta, conhost)
//   7. Baseline-to-current inventory drift & risk escalation
import { test } from "node:test";
import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";

import { applyAllowlistToSignals } from "../src/allowlist.mjs";
import { loadCatalog } from "../src/catalog.mjs";
import { diffInventories } from "../src/diff.mjs";
import { buildInventory, collectProbes, PROBE_IDS } from "../src/scan.mjs";
import { evaluateSignals } from "../src/signals.mjs";

const realCatalog = loadCatalog("data/rmm-catalog.json");

function csvEscape(v) {
  const s = String(v ?? "");
  return /[",\n\r]/.test(s) ? `"${s.replaceAll('"', '""')}"` : `"${s}"`;
}

function makeProbeOutputs({ processes = [], services = [], uninstalls = [], tasks = [] } = {}) {
  const procCsv = [
    '"Name","ExecutablePath","CommandLine"',
    ...processes.map((p) => [p.name, p.path ?? "", p.cmd ?? ""].map(csvEscape).join(",")),
  ].join("\n");
  const svcCsv = [
    '"Name","DisplayName","PathName","State","StartMode"',
    ...services.map((s) => [s.name, s.display ?? s.name, s.pathname, s.state ?? "Running", s.startmode ?? "Auto"].map(csvEscape).join(",")),
  ].join("\n");
  const uninstCsv = [
    '"DisplayName","InstallLocation"',
    ...uninstalls.map((u) => [u.display, u.location ?? ""].map(csvEscape).join(",")),
  ].join("\n");
  const taskCsv = tasks
    .map((t) => [t.name, t.next ?? "2026-12-01 03:00", t.status ?? "Ready"].map(csvEscape).join(","))
    .join("\n");
  return {
    "process-list": procCsv,
    "service-list": svcCsv,
    "uninstall-list": uninstCsv,
    "task-list": taskCsv,
  };
}

function runSyntheticHost(hostSpec) {
  const outputs = makeProbeOutputs(hostSpec.probes);
  const runner = (id) =>
    PROBE_IDS.includes(id)
      ? { ok: true, stdout: outputs[id] ?? "", stderr: "", status: 0, error: null }
      : { ok: false, stdout: "", stderr: "", status: null, error: "unknown" };
  const { probes } = collectProbes(runner);
  const invDoc = buildInventory(realCatalog, probes);
  const rawSignals = evaluateSignals(realCatalog, invDoc.inventory);
  const { signals, suppressed } = applyAllowlistToSignals(rawSignals, invDoc.inventory, hostSpec.allowlist ?? null);
  return { invDoc, rawSignals, signals, suppressed };
}

const BENIGN_BASELINE_PROCESSES = [
  { name: "System", path: "", cmd: "" },
  { name: "svchost.exe", path: "C:\\Windows\\System32\\svchost.exe", cmd: "C:\\Windows\\System32\\svchost.exe -k netsvcs" },
  { name: "explorer.exe", path: "C:\\Windows\\explorer.exe", cmd: "C:\\Windows\\explorer.exe" },
  { name: "MsMpEng.exe", path: "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe", cmd: "" },
  { name: "msedge.exe", path: "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", cmd: "" },
  { name: "cmd.exe", path: "C:\\Windows\\System32\\cmd.exe", cmd: "cmd.exe /c dir C:\\Users" },
  { name: "powershell.exe", path: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", cmd: "powershell.exe -NoProfile -Command \"Write-Host 'Checking AnyDesk.exe status'\"" },
  { name: "conhost.exe", path: "C:\\Windows\\System32\\conhost.exe", cmd: "conhost.exe 0xffffffff -ForceV1" },
  { name: "rundll32.exe", path: "C:\\Windows\\System32\\rundll32.exe", cmd: "rundll32.exe shell32.dll,Control_RunDLL" },
  { name: "wscript.exe", path: "C:\\Windows\\System32\\wscript.exe", cmd: "wscript.exe //B C:\\Windows\\System32\\slmgr.vbs" },
];

const CORP_ALLOWLIST = {
  schema: "rmm-sentinel-allowlist/1",
  allowed: [
    {
      tool_id: "teamviewer",
      reason: "Corporate IT helpdesk standard",
      paths: ["C:\\Program Files\\TeamViewer\\*", "D:\\CorpTools\\TeamViewer\\*"],
      services: ["TeamViewer"],
      allow_wrappers: false,
    },
  ],
};

const SCENARIOS = [
  // --- Category 1: Benign enterprise hosts (Negative for both RMM presence & abuse signals) ---
  {
    id: "benign-workstation",
    expectRmm: false,
    expectSignal: false,
    probes: {
      processes: BENIGN_BASELINE_PROCESSES,
      services: [
        { name: "WinDefend", pathname: "\"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\MsMpEng.exe\"" },
        { name: "Spooler", pathname: "C:\\Windows\\System32\\spoolsv.exe" },
      ],
      uninstalls: [
        { display: "Microsoft Edge", location: "C:\\Program Files (x86)\\Microsoft\\Edge\\Application" },
        { display: "7-Zip 24.08", location: "C:\\Program Files\\7-Zip\\" },
      ],
      tasks: [{ name: "\\Microsoft\\Windows\\WindowsUpdate\\Scheduled Start" }],
    },
  },
  {
    id: "benign-dev-host-with-benign-wrappers",
    expectRmm: false,
    expectSignal: false,
    probes: {
      processes: [
        ...BENIGN_BASELINE_PROCESSES,
        { name: "pwsh.exe", path: "C:\\Program Files\\PowerShell\\7\\pwsh.exe", cmd: "pwsh.exe -c \"Get-ChildItem C:\\Projects\"" },
        { name: "cscript.exe", path: "C:\\Windows\\System32\\cscript.exe", cmd: "cscript.exe //Nologo C:\\Scripts\\inventory.vbs" },
      ],
      services: [{ name: "W32Time", pathname: "C:\\Windows\\System32\\svchost.exe -k LocalService" }],
      uninstalls: [{ display: "Node.js", location: "C:\\Program Files\\nodejs\\" }],
      tasks: [{ name: "\\Corp\\NightlyBackup" }],
    },
  },

  // --- Category 2: Authorized RMM in standard install paths (Positive for RMM, Negative for abuse signals) ---
  {
    id: "authorized-teamviewer-standard",
    expectRmm: true,
    expectedTools: ["teamviewer"],
    expectSignal: false,
    probes: {
      processes: [
        ...BENIGN_BASELINE_PROCESSES,
        { name: "TeamViewer_Service.exe", path: "C:\\Program Files\\TeamViewer\\TeamViewer_Service.exe" },
      ],
      services: [
        { name: "TeamViewer", pathname: "\"C:\\Program Files\\TeamViewer\\TeamViewer_Service.exe\" -service" },
      ],
      uninstalls: [{ display: "TeamViewer", location: "C:\\Program Files\\TeamViewer\\" }],
    },
  },
  {
    id: "authorized-anydesk-appdata",
    expectRmm: true,
    expectedTools: ["anydesk"],
    expectSignal: false,
    probes: {
      processes: [
        ...BENIGN_BASELINE_PROCESSES,
        { name: "AnyDesk.exe", path: "C:\\Users\\Alice\\AppData\\Roaming\\AnyDesk\\AnyDesk.exe" },
      ],
      services: [
        { name: "AnyDesk", pathname: "\"C:\\Users\\Alice\\AppData\\Roaming\\AnyDesk\\AnyDesk.exe\" --service" },
      ],
    },
  },
  {
    id: "authorized-remotepc-standard",
    expectRmm: true,
    expectedTools: ["remotepc"],
    expectSignal: false,
    probes: {
      processes: [
        ...BENIGN_BASELINE_PROCESSES,
        { name: "RPCService.exe", path: "C:\\Program Files (x86)\\RemotePC\\RPCService.exe" },
      ],
      services: [
        { name: "RemotePCService", pathname: "C:\\Program Files (x86)\\RemotePC\\RPCService.exe" },
      ],
      uninstalls: [{ display: "RemotePC", location: "C:\\Program Files (x86)\\RemotePC\\" }],
    },
  },
  {
    id: "authorized-teamviewer-custom-dir-with-allowlist",
    expectRmm: true,
    expectedTools: ["teamviewer"],
    expectSignal: false,
    allowlist: CORP_ALLOWLIST,
    probes: {
      processes: [
        ...BENIGN_BASELINE_PROCESSES,
        { name: "TeamViewer_Service.exe", path: "D:\\CorpTools\\TeamViewer\\TeamViewer_Service.exe" },
      ],
      services: [
        { name: "TeamViewer", pathname: "\"D:\\CorpTools\\TeamViewer\\TeamViewer_Service.exe\"" },
      ],
      uninstalls: [{ display: "TeamViewer", location: "D:\\CorpTools\\TeamViewer\\" }],
    },
  },

  // --- Category 3: Unauthorized / Masquerading / User-Writable Paths (Positive for both) ---
  {
    id: "abuse-anydesk-downloads",
    expectRmm: true,
    expectedTools: ["anydesk"],
    expectSignal: true,
    expectedRules: ["RS-SIG-002"],
    probes: {
      processes: [
        ...BENIGN_BASELINE_PROCESSES,
        { name: "AnyDesk.exe", path: "C:\\Users\\Alice\\Downloads\\AnyDesk.exe" },
      ],
    },
  },
  {
    id: "abuse-rustdesk-temp-env",
    expectRmm: true,
    expectedTools: ["rustdesk"],
    expectSignal: true,
    expectedRules: ["RS-SIG-002"],
    probes: {
      processes: [
        ...BENIGN_BASELINE_PROCESSES,
        { name: "rustdesk.exe", path: "%TEMP%\\rustdesk.exe" },
      ],
    },
  },
  {
    id: "abuse-teamviewer-traversal-public",
    expectRmm: true,
    expectedTools: ["teamviewer"],
    expectSignal: true,
    expectedRules: ["RS-SIG-001", "RS-SIG-002"],
    probes: {
      processes: [
        ...BENIGN_BASELINE_PROCESSES,
        { name: "TeamViewer.exe", path: "C:\\Program Files\\TeamViewer\\..\\..\\Users\\Public\\TeamViewer.exe" },
      ],
      services: [
        { name: "TeamViewer", pathname: "C:\\Program Files\\TeamViewer\\..\\..\\Users\\Public\\TeamViewer.exe" },
      ],
    },
  },
  {
    id: "abuse-teamviewer-renamed-service-binary",
    expectRmm: true,
    expectedTools: ["teamviewer"],
    expectSignal: true,
    expectedRules: ["RS-SIG-003"],
    probes: {
      services: [
        { name: "TeamViewer", pathname: "C:\\Program Files\\TeamViewer\\svchost_helper.exe" },
      ],
    },
  },

  // --- Category 4: NTFS Alternate Data Streams (ADS) ---
  {
    id: "abuse-ads-anydesk-service",
    expectRmm: true,
    expectedTools: ["anydesk"],
    expectSignal: true,
    expectedRules: ["RS-SIG-001"],
    probes: {
      services: [
        { name: "UpdateHelper", pathname: "C:\\Users\\Public\\AnyDesk.exe:hidden --service" },
      ],
    },
  },

  // --- Category 5: Wrapper-launched RMM binaries (cmd, powershell, pwsh, rundll32, wscript, cscript, mshta, conhost) ---
  {
    id: "abuse-wrapper-cmd-anydesk",
    expectRmm: true,
    expectedTools: ["anydesk"],
    expectSignal: true,
    expectedRules: ["RS-SIG-002", "RS-SIG-006"],
    probes: {
      processes: [
        ...BENIGN_BASELINE_PROCESSES,
        { name: "cmd.exe", path: "C:\\Windows\\System32\\cmd.exe", cmd: "cmd.exe /c \"C:\\Users\\Public\\AnyDesk.exe\" --silent" },
      ],
    },
  },
  {
    id: "abuse-wrapper-powershell-rustdesk",
    expectRmm: true,
    expectedTools: ["rustdesk"],
    expectSignal: true,
    expectedRules: ["RS-SIG-002", "RS-SIG-006"],
    probes: {
      processes: [
        ...BENIGN_BASELINE_PROCESSES,
        { name: "powershell.exe", path: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", cmd: "powershell.exe -NoProfile -WindowStyle Hidden -Command \"& 'C:\\Users\\Alice\\Downloads\\rustdesk.exe'\"" },
      ],
    },
  },
  {
    id: "abuse-wrapper-pwsh-teamviewer-allowlist-bypass-attempt",
    expectRmm: true,
    expectedTools: ["teamviewer"],
    expectSignal: true,
    expectedRules: ["RS-SIG-006"],
    allowlist: CORP_ALLOWLIST,
    probes: {
      processes: [
        ...BENIGN_BASELINE_PROCESSES,
        { name: "pwsh.exe", path: "C:\\Program Files\\PowerShell\\7\\pwsh.exe", cmd: "pwsh.exe -c \"C:\\Program Files\\TeamViewer\\TeamViewer.exe\"" },
      ],
    },
  },
  {
    id: "abuse-wrapper-rundll32-service",
    expectRmm: true,
    expectedTools: ["anydesk"],
    expectSignal: true,
    expectedRules: ["RS-SIG-001", "RS-SIG-006"],
    probes: {
      services: [
        { name: "SvcHelper", pathname: "rundll32.exe \"C:\\Users\\Public\\AnyDesk.exe\",EntryPoint" },
      ],
    },
  },
  {
    id: "abuse-wrapper-wscript-cscript-mshta-conhost",
    expectRmm: true,
    expectedTools: ["anydesk", "rustdesk"],
    expectSignal: true,
    expectedRules: ["RS-SIG-002", "RS-SIG-006"],
    probes: {
      processes: [
        ...BENIGN_BASELINE_PROCESSES,
        { name: "wscript.exe", path: "C:\\Windows\\System32\\wscript.exe", cmd: "wscript.exe //B \"C:\\Temp\\AnyDesk.exe\"" },
        { name: "cscript.exe", path: "C:\\Windows\\System32\\cscript.exe", cmd: "cscript.exe //Nologo C:\\Temp\\rustdesk.exe" },
        { name: "mshta.exe", path: "C:\\Windows\\System32\\mshta.exe", cmd: "mshta.exe \"C:\\Temp\\AnyDesk.exe\"" },
        { name: "conhost.exe", path: "C:\\Windows\\System32\\conhost.exe", cmd: "conhost.exe --headless \"C:\\Temp\\rustdesk.exe\"" },
      ],
    },
  },
];

function computeMetrics(cm) {
  const precision = cm.tp + cm.fp > 0 ? cm.tp / (cm.tp + cm.fp) : 1;
  const recall = cm.tp + cm.fn > 0 ? cm.tp / (cm.tp + cm.fn) : 1;
  const fpr = cm.fp + cm.tn > 0 ? cm.fp / (cm.fp + cm.tn) : 0;
  const fnr = cm.fn + cm.tp > 0 ? cm.fn / (cm.fn + cm.tp) : 0;
  return { ...cm, precision, recall, fpr, fnr };
}

test("reproducible detection evaluation harness over synthetic Windows inventories", (t) => {
  const invCm = { tp: 0, fp: 0, tn: 0, fn: 0 };
  const sigCm = { tp: 0, fp: 0, tn: 0, fn: 0 };

  const t0 = performance.now();
  for (const sc of SCENARIOS) {
    const res = runSyntheticHost(sc);
    const detectedIds = new Set(res.invDoc.inventory.map((e) => e.tool_id));
    const hasRmm = detectedIds.size > 0;
    const detectedRules = new Set(res.signals.map((s) => s.rule_id));
    const hasSignal = res.signals.length > 0;

    if (sc.expectRmm) {
      const allExpectedFound = (sc.expectedTools ?? []).every((id) => detectedIds.has(id));
      if (hasRmm && allExpectedFound) invCm.tp++;
      else invCm.fn++;
    } else if (hasRmm) {
      invCm.fp++;
    } else {
      invCm.tn++;
    }

    if (sc.expectSignal) {
      const allRulesFound = (sc.expectedRules ?? []).every((r) => detectedRules.has(r));
      if (hasSignal && allRulesFound) sigCm.tp++;
      else sigCm.fn++;
    } else if (hasSignal) {
      sigCm.fp++;
    } else {
      sigCm.tn++;
    }

    assert.equal(hasRmm, sc.expectRmm, `${sc.id}: unexpected RMM presence (${[...detectedIds].join(",")})`);
    for (const id of sc.expectedTools ?? []) {
      assert.ok(detectedIds.has(id), `${sc.id}: missing expected tool ${id}`);
    }
    assert.equal(hasSignal, sc.expectSignal, `${sc.id}: unexpected signals (${JSON.stringify(res.signals)})`);
    for (const r of sc.expectedRules ?? []) {
      assert.ok(detectedRules.has(r), `${sc.id}: missing expected rule ${r} (got ${[...detectedRules].join(",")})`);
    }
  }
  const elapsedMs = performance.now() - t0;

  const invMetrics = computeMetrics(invCm);
  const sigMetrics = computeMetrics(sigCm);

  t.diagnostic(
    `Eval harness (${SCENARIOS.length} hosts, ${realCatalog.tools.length} catalog tools): ` +
    `inventory P=${invMetrics.precision.toFixed(3)} R=${invMetrics.recall.toFixed(3)} FPR=${invMetrics.fpr.toFixed(3)} FNR=${invMetrics.fnr.toFixed(3)} | ` +
    `signals P=${sigMetrics.precision.toFixed(3)} R=${sigMetrics.recall.toFixed(3)} FPR=${sigMetrics.fpr.toFixed(3)} FNR=${sigMetrics.fnr.toFixed(3)} | ` +
    `runtime=${elapsedMs.toFixed(2)}ms (${(elapsedMs / SCENARIOS.length).toFixed(2)}ms/host)`,
  );

  assert.equal(invMetrics.precision, 1);
  assert.equal(invMetrics.recall, 1);
  assert.equal(invMetrics.fpr, 0);
  assert.equal(invMetrics.fnr, 0);
  assert.equal(sigMetrics.precision, 1);
  assert.equal(sigMetrics.recall, 1);
  assert.equal(sigMetrics.fpr, 0);
  assert.equal(sigMetrics.fnr, 0);
});

test("evaluation harness: baseline-to-current drift catches relocation and wrapper escalation", () => {
  const baseHost = runSyntheticHost(SCENARIOS.find((s) => s.id === "authorized-teamviewer-standard"));
  const driftedHost = runSyntheticHost({
    id: "drifted-teamviewer-powershell",
    probes: {
      processes: [
        ...BENIGN_BASELINE_PROCESSES,
        { name: "TeamViewer_Service.exe", path: "C:\\Program Files\\TeamViewer\\TeamViewer_Service.exe" },
        { name: "powershell.exe", path: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", cmd: "powershell.exe -c \"C:\\Users\\Public\\TeamViewer.exe\"" },
      ],
      services: [
        { name: "TeamViewer", pathname: "\"C:\\Program Files\\TeamViewer\\TeamViewer_Service.exe\" -service" },
      ],
    },
  });

  const diff = diffInventories(baseHost.invDoc, driftedHost.invDoc, {
    catalog: realCatalog,
    allowlist: CORP_ALLOWLIST,
  });
  assert.equal(diff.summary.changed_tools, 1);
  assert.equal(diff.summary.risk_escalations, 1);
  assert.equal(diff.summary.highest_new_severity, "high");
  assert.deepEqual(diff.changed_tools[0].wrapper_changes.added, ["powershell.exe"]);
  assert.deepEqual(diff.changed_tools[0].path_changes.added, ["C:\\Users\\Public\\TeamViewer.exe"]);
});
