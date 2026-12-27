#!/usr/bin/env node
// rmm-sentinel.mjs — CLI entry point (wiring only, no logic of its own).
//
// Commands:
//   scan      read-only inventory of catalogued RMM tools on this Windows host
//   signals   evaluate abuse-signal heuristics over the inventory
//   ioc       generate IOC/detection-rule output from the catalog (offline)
//   tools     list the shipped catalog
//   version   print the version
//
// Exit codes: 0 = clean / below fail-on, 1 = signals at or above fail-on,
// 2 = usage or runtime error (bad flags, unreadable catalog, non-Windows
// host for scan/signals, probe misconfiguration).

import process from "node:process";

import { AllowlistError, applyAllowlistToSignals, loadAllowlist } from "./src/allowlist.mjs";
import { CatalogError, loadCatalog, toolCount } from "./src/catalog.mjs";
import { DiffError, diffFailsOn, diffInventories, loadSnapshot } from "./src/diff.mjs";
import { iocCsv, iocJson, sigmaYaml } from "./src/ioc.mjs";
import { renderDiffText, renderInventoryText, renderIocText, renderSignalsText, writeIfOut } from "./src/report.mjs";
import { isWindows, runProbe } from "./src/runner.mjs";
import { VERSION } from "./src/version.mjs";
import { buildInventory, collectProbes } from "./src/scan.mjs";
import { evaluateSignals, failsOn, SIGNAL_RULES } from "./src/signals.mjs";

const VALUE_FLAGS = new Set(["format", "out", "fail-on", "catalog", "allowlist", "many-families-threshold"]);

const USAGE = `RMM-Sentinel ${VERSION} - defensive, read-only RMM scanner

usage: node rmm-sentinel.mjs <command> [args] [flags]

commands:
  scan       read-only RMM inventory (services, processes, uninstall entries, tasks)
  signals    abuse-signal heuristics over the inventory
  diff       compare two JSON scan snapshots: diff <baseline.json> <current.json>
  ioc        IOC / detection-rule generator (offline, catalog only)
  tools      list the shipped catalog
  version    print the version

flags:
  --format <text|json>     output format (scan/signals/diff/tools); ioc: json|csv|sigma
  --out <file>             opt-in: the ONLY filesystem write this tool ever does
  --fail-on <info|low|medium|high>   exit 1 when a signal/escalation at/above this
                                     severity exists (default: high)
  --catalog <file>         alternative catalog JSON (default: data/rmm-catalog.json)
  --allowlist <file>       authorized RMM policy JSON (signals/diff FP reduction)
  --require-complete       scan/signals: exit 2 on failed probes or malformed rows
  --many-families-threshold <n>      RS-SIG-005 threshold (default: 4)
  --help                   this text

Windows only for scan/signals. diff/ioc/tools work on every platform.
Scan changes nothing: probes are read-only queries (see src/runner.mjs).

Exit codes: 0 = clean / below fail-on, 1 = signals or escalations at or above
fail-on, 2 = usage or runtime error (bad flags, unreadable catalog/allowlist/
snapshot, non-Windows host, probe misconfiguration).
`;

function fail(message) {
  process.stderr.write(`rmm-sentinel: ${message}\n`);
  return 2;
}

function parseFlags(argv) {
  const flags = {};
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") flags.help = true;
    else if (arg === "--version") flags.version = true;
    else if (arg === "--require-complete") flags["require-complete"] = true;
    else if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      let name;
      let value;
      if (eq >= 0) {
        name = arg.slice(2, eq);
        value = arg.slice(eq + 1);
      } else {
        name = arg.slice(2);
        value = argv[i + 1];
        i++;
      }
      if (name === "require-complete") return { error: "--require-complete takes no value" };
      if (!VALUE_FLAGS.has(name)) return { error: `unknown flag --${name}` };
      if (!value || value.startsWith("--")) return { error: `flag --${name} requires a value` };
      flags[name] = value;
    } else {
      positional.push(arg);
    }
  }
  return { flags, positional };
}

function catalogPath(flags) {
  return flags.catalog ?? "data/rmm-catalog.json";
}

function loadValidatedCatalog(flags) {
  return loadCatalog(catalogPath(flags));
}

function emit(flags, content) {
  if (flags.out) {
    const written = writeIfOut(content, flags.out);
    process.stdout.write(`rmm-sentinel: wrote ${written}\n`);
  } else {
    process.stdout.write(`${content}\n`);
  }
}

function checkCompleteness(flags, doc) {
  if (flags["require-complete"] && (doc.probes_failed.length || doc.skipped_rows)) {
    return fail(`incomplete scan: ${doc.probes_failed.length} failed probe(s), ${doc.skipped_rows} malformed row(s)`);
  }
  return 0;
}

function cmdScan(flags, probe, windows) {
  if (!windows) {
    return fail("scan requires Windows (read-only local probes); 'ioc' and 'tools' work everywhere");
  }
  const catalog = loadValidatedCatalog(flags);
  const { probes, warnings } = collectProbes(probe);
  const doc = buildInventory(catalog, probes);
  const out = {
    schema_version: "1.0",
    generator: "rmm-sentinel",
    generator_version: VERSION,
    version: VERSION,
    catalog_version: catalog.version,
    catalog_tools: toolCount(catalog),
    probes_run: doc.probes_run,
    probes_failed: doc.probes_failed,
    warnings,
    skipped_rows: doc.skipped_rows,
    inventory: doc.inventory,
  };
  if (flags.format === "json") {
    emit(flags, JSON.stringify(out, null, 2));
  } else {
    emit(flags, renderInventoryText(out));
  }
  return checkCompleteness(flags, doc);
}

function cmdSignals(flags, probe, windows) {
  if (!windows) {
    return fail("signals requires Windows (read-only local probes); 'ioc' and 'tools' work everywhere");
  }
  const catalog = loadValidatedCatalog(flags);
  const failOn = flags["fail-on"] ?? "high";
  if (!(["info", "low", "medium", "high"].includes(failOn))) {
    return fail(`--fail-on must be one of info|low|medium|high (got '${failOn}')`);
  }
  const threshold = flags["many-families-threshold"]
    ? Number(flags["many-families-threshold"])
    : undefined;
  if (threshold !== undefined && (!/^[0-9]+$/.test(flags["many-families-threshold"]) || !Number.isSafeInteger(threshold) || threshold < 1)) {
    return fail("--many-families-threshold must be a positive integer");
  }
  const allowlist = flags.allowlist ? loadAllowlist(flags.allowlist) : null;
  const { probes, warnings } = collectProbes(probe);
  const doc = buildInventory(catalog, probes);
  const rawSignals = evaluateSignals(catalog, doc.inventory, { manyFamiliesThreshold: threshold });
  const { signals, suppressed } = applyAllowlistToSignals(rawSignals, doc.inventory, allowlist, {
    manyFamiliesThreshold: threshold,
  });
  const failing = failsOn(signals, failOn);
  const out = {
    schema_version: "1.0",
    generator: "rmm-sentinel",
    generator_version: VERSION,
    version: VERSION,
    catalog_version: catalog.version,
    fail_on: failOn,
    rules: SIGNAL_RULES.map((r) => ({ id: r.id, severity: r.severity, title: r.title })),
    inventory_tools: doc.inventory.length,
    signals,
    ...(allowlist ? { suppressed_signals: suppressed } : {}),
    failing_count: failing.length,
    probes_run: doc.probes_run,
    probes_failed: doc.probes_failed,
    skipped_rows: doc.skipped_rows,
    warnings,
  };
  if (flags.format === "json") {
    emit(flags, JSON.stringify(out, null, 2));
  } else {
    emit(flags, renderSignalsText(out));
  }
  const incomplete = checkCompleteness(flags, doc);
  if (incomplete) return incomplete;
  if (failing.length === 0) return 0;
  const warningStream = flags.format === "json" ? process.stderr : process.stdout;
  warningStream.write(`WARNING: ${failing.length} signal(s) at or above --fail-on ${failOn}\n`);
  return 1;
}

function cmdDiff(flags, positionalArgs) {
  if (positionalArgs.length !== 2) {
    return fail("diff requires exactly two snapshot paths: diff <baseline.json> <current.json>");
  }
  const failOn = flags["fail-on"] ?? "high";
  if (!(["info", "low", "medium", "high"].includes(failOn))) {
    return fail(`--fail-on must be one of info|low|medium|high (got '${failOn}')`);
  }
  const threshold = flags["many-families-threshold"]
    ? Number(flags["many-families-threshold"])
    : undefined;
  if (threshold !== undefined && (!/^[0-9]+$/.test(flags["many-families-threshold"]) || !Number.isSafeInteger(threshold) || threshold < 1)) {
    return fail("--many-families-threshold must be a positive integer");
  }
  const catalog = loadValidatedCatalog(flags);
  const allowlist = flags.allowlist ? loadAllowlist(flags.allowlist) : null;
  const baselineDoc = loadSnapshot(positionalArgs[0]);
  const currentDoc = loadSnapshot(positionalArgs[1]);
  const diff = diffInventories(baselineDoc, currentDoc, {
    catalog,
    allowlist,
    manyFamiliesThreshold: threshold,
  });
  const failing = diffFailsOn(diff, failOn);
  const out = {
    schema_version: "1.0",
    generator: "rmm-sentinel",
    generator_version: VERSION,
    version: VERSION,
    catalog_version: catalog.version,
    fail_on: failOn,
    baseline: positionalArgs[0],
    current: positionalArgs[1],
    ...diff,
    failing_count: failing.length,
  };
  if (flags.format === "json") {
    emit(flags, JSON.stringify(out, null, 2));
  } else {
    emit(flags, renderDiffText(out));
  }
  if (failing.length === 0) return 0;
  const warningStream = flags.format === "json" ? process.stderr : process.stdout;
  warningStream.write(`WARNING: ${failing.length} diff risk item(s) at or above --fail-on ${failOn}\n`);
  return 1;
}

function cmdIoc(flags) {
  const catalog = loadValidatedCatalog(flags);
  const meta = { version: VERSION };
  let content;
  let format = flags.format ?? "json";
  if (format === "json") content = JSON.stringify(iocJson(catalog, meta), null, 2);
  else if (format === "csv") content = iocCsv(catalog);
  else if (format === "sigma") content = sigmaYaml(catalog);
  else return fail(`--format for ioc must be json|csv|sigma (got '${format}')`);
  emit(flags, content);
  return 0;
}

function cmdTools(flags) {
  const catalog = loadValidatedCatalog(flags);
  if (flags.format === "json") {
    emit(flags, JSON.stringify({ version: VERSION, catalog_version: catalog.version, catalog_tools: toolCount(catalog), tools: catalog.tools.map((t) => ({ id: t.id, name: t.name })) }, null, 2));
    return 0;
  }
  const lines = [`RMM-Sentinel ${VERSION} - shipped catalog (schema ${catalog.schema})`, `catalog: ${catalog.version}, ${toolCount(catalog)} tools, generated ${catalog.generated_at}`, `source: ${catalog.source.name} (${catalog.source.url}, ${catalog.source.license}, snapshot ${catalog.source.snapshot_date})`, ""];
  for (const tool of catalog.tools) {
    const kinds = Object.entries(tool.artifacts)
      .map(([k, v]) => `${k}:${v.length}`)
      .join(" ");
    lines.push(`${tool.id.padEnd(40)} ${tool.name}  [${kinds}]`);
  }
  emit(flags, lines.join("\n"));
  return 0;
}

export function main(argv, { probe = runProbe, windows = isWindows() } = {}) {
  if (argv.includes("--help") || argv.includes("-h")) {
    process.stdout.write(USAGE);
    return 0;
  }
  if (argv.includes("--version")) {
    process.stdout.write(`rmm-sentinel ${VERSION}\n`);
    return 0;
  }
  const { flags, positional, error } = parseFlags(argv);
  if (error) return fail(error);
  const command = positional[0];
  const extra = positional.slice(1);
  if (command !== "diff" && extra.length > 0) {
    return fail(`unexpected argument: '${extra[0]}' (commands take no positional arguments)`);
  }
  if (flags["require-complete"] && command !== "scan" && command !== "signals") {
    return fail("--require-complete is available for scan and signals");
  }
  if (flags.allowlist && command !== "signals" && command !== "diff") {
    return fail("--allowlist is available for signals and diff");
  }
  const formats = command === "ioc" ? ["json", "csv", "sigma"]
    : ["scan", "signals", "diff", "tools"].includes(command) ? ["text", "json"] : null;
  if (flags.format && formats && !formats.includes(flags.format)) {
    return fail(`--format for ${command} must be ${formats.join("|")} (got '${flags.format}')`);
  }
  try {
    switch (command) {
      case "scan":
        return cmdScan(flags, probe, windows);
      case "signals":
        return cmdSignals(flags, probe, windows);
      case "diff":
        return cmdDiff(flags, extra);
      case "ioc":
        return cmdIoc(flags);
      case "tools":
        return cmdTools(flags);
      case "version":
        process.stdout.write(`rmm-sentinel ${VERSION}\n`);
        return 0;
      case undefined:
        process.stdout.write(USAGE);
        return 2;
      default:
        return fail(`unknown command: '${command}'`);
    }
  } catch (err) {
    if (err instanceof CatalogError || err instanceof AllowlistError || err instanceof DiffError) {
      return fail(err.message);
    }
    return fail(`runtime error: ${err.message}`);
  }
}

const invoked = process.argv[1] ?? "";
if (invoked.endsWith("rmm-sentinel.mjs")) {
  process.exit(main(process.argv.slice(2)));
}
