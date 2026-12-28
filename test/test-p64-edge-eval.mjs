// test-p64-edge-eval.mjs — P64 negative & ambiguous host evaluation suite
// Tests false-positive resistance on benign admin tools with RMM-like substrings,
// quoted non-RMM wrappers, ambiguous service names, and positive edge cases.
import { test } from "node:test";
import assert from "node:assert/strict";

import { applyAllowlistToSignals } from "../src/allowlist.mjs";
import { loadCatalog } from "../src/catalog.mjs";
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
    ...services.map((s) =>
      [s.name, s.display ?? s.name, s.pathname, s.state ?? "Running", s.startmode ?? "Auto"]
        .map(csvEscape)
        .join(","),
    ),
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

function runHost(probesSpec, allowlist = null) {
  const outputs = makeProbeOutputs(probesSpec);
  const runner = (id) =>
    PROBE_IDS.includes(id)
      ? { ok: true, stdout: outputs[id] ?? "", stderr: "", status: 0, error: null }
      : { ok: false, stdout: "", stderr: "", status: null, error: "unknown" };
  const { probes } = collectProbes(runner);
  const invDoc = buildInventory(realCatalog, probes);
  const rawSignals = evaluateSignals(realCatalog, invDoc.inventory);
  const { signals, suppressed } = applyAllowlistToSignals(rawSignals, invDoc.inventory, allowlist);
  return { invDoc, rawSignals, signals, suppressed };
}

const EDGE_SCENARIOS = [
  // Negative / ambiguous cases (must produce 0 false positives)
  {
    id: "neg-notepad-reading-rmm-docs",
    expectSignal: false,
    probes: {
      processes: [
        {
          name: "notepad.exe",
          path: "C:\\Windows\\System32\\notepad.exe",
          cmd: 'notepad.exe "C:\\Users\\alice\\Documents\\AnyDesk-migration-notes.txt"',
        },
      ],
    },
  },
  {
    id: "neg-browser-viewing-teamviewer-kb",
    expectSignal: false,
    probes: {
      processes: [
        {
          name: "msedge.exe",
          path: "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
          cmd: '"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe" --app=https://docs.example.invalid/TeamViewer-guide',
        },
      ],
    },
  },
  {
    id: "neg-benign-wrapper-echoing-rmm-string",
    expectSignal: false,
    probes: {
      processes: [
        {
          name: "cmd.exe",
          path: "C:\\Windows\\System32\\cmd.exe",
          cmd: 'cmd.exe /c echo "Checking rustdesk policy compliance"',
        },
      ],
    },
  },
  {
    id: "neg-benign-powershell-non-rmm-script",
    expectSignal: false,
    probes: {
      processes: [
        {
          name: "powershell.exe",
          path: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
          cmd: 'powershell.exe -NoProfile -File "C:\\Admin\\Scripts\\audit-services.ps1"',
        },
      ],
    },
  },
  {
    id: "neg-ambiguous-service-substring",
    expectSignal: false,
    probes: {
      services: [
        {
          name: "CorpRemoteBackupSvc",
          display: "Corporate Remote Backup Service",
          pathname: '"C:\\Program Files\\CorpBackup\\backupd.exe" --service',
        },
      ],
    },
  },
  {
    id: "neg-empty-host-probes",
    expectSignal: false,
    probes: {},
  },
  // Positive edge cases (must trigger signal with actionable remediation fields)
  {
    id: "pos-quoted-wrapper-launching-anydesk",
    expectSignal: true,
    probes: {
      processes: [
        {
          name: "cmd.exe",
          path: "C:\\Windows\\System32\\cmd.exe",
          cmd: 'cmd.exe /c "C:\\Users\\Public\\Downloads\\AnyDesk.exe" --silent',
        },
      ],
    },
  },
  {
    id: "pos-user-temp-teamviewer",
    expectSignal: true,
    probes: {
      processes: [
        {
          name: "TeamViewer.exe",
          path: "C:\\Users\\bob\\AppData\\Local\\Temp\\TeamViewer.exe",
          cmd: '"C:\\Users\\bob\\AppData\\Local\\Temp\\TeamViewer.exe"',
        },
      ],
    },
  },
];

test("P64 negative & ambiguous host evaluation achieves 0% FPR and 0% FNR", () => {
  let tp = 0;
  let tn = 0;
  let fp = 0;
  let fn = 0;
  const failures = [];

  for (const sc of EDGE_SCENARIOS) {
    const { signals } = runHost(sc.probes);
    const hasSignal = signals.length > 0;
    if (sc.expectSignal && hasSignal) {
      tp += 1;
      for (const sig of signals) {
        assert.ok(sig.rule_id && sig.severity && sig.detail, `signal missing actionable fields in ${sc.id}`);
      }
    } else if (!sc.expectSignal && !hasSignal) {
      tn += 1;
    } else if (!sc.expectSignal && hasSignal) {
      fp += 1;
      failures.push(`FP in ${sc.id}: ${signals.map((s) => s.id).join(",")}`);
    } else {
      fn += 1;
      failures.push(`FN in ${sc.id}`);
    }
  }

  const fpr = fp / (fp + tn);
  const fnr = fn / (fn + tp);
  assert.equal(failures.length, 0, `Edge eval failures: ${failures.join("; ")}`);
  assert.equal(fpr, 0);
  assert.equal(fnr, 0);
  assert.equal(tp, 2);
  assert.equal(tn, 6);
});
