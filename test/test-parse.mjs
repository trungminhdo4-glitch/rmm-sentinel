// test-parse.mjs — pure parser and path-helper tests (node:test, offline).
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  clip,
  expandWinVars,
  extractServiceExecutable,
  extractWrappedExecutable,
  hasTypicalInstallDirs,
  ikey,
  isTypicalInstallPath,
  isUserWritablePath,
  parseCsv,
  parseCsvRow,
  parsePowerShellCsv,
  typicalDirPrefix,
  wildcardMatch,
  windowsBasename,
  windowsDirname,
} from "../src/parse.mjs";
import { loadCatalog } from "../src/catalog.mjs";

test("extractServiceExecutable separates the binary from its arguments", () => {
  const cases = [
    ['"C:\\Program Files\\T\\agent.exe" --cfg "C:\\a\\b.ini"', "C:\\Program Files\\T\\agent.exe"],
    ["C:\\Program Files\\T\\agent.exe --service", "C:\\Program Files\\T\\agent.exe"],
    ["C:\\Program Files\\T\\agent.exe -c C:\\x\\helper.exe", "C:\\Program Files\\T\\agent.exe"],
    ["C:\\Program Files\\T\\AGENT.EXE", "C:\\Program Files\\T\\AGENT.EXE"],
    ["C:\\Program Files\\T\\agent", "C:\\Program Files\\T\\agent"],
    ["C:\\Program Files\\T.executor\\agent.exe -k", "C:\\Program Files\\T.executor\\agent.exe"],
    ['"C:\\Program Files\\T\\agent.exe --service', "C:\\Program Files\\T\\agent.exe"],
    ['""', ""], ["", ""], ["   ", ""], [null, ""], [undefined, ""],
  ];
  for (const [command, expected] of cases) {
    assert.equal(extractServiceExecutable(command), expected, String(command));
  }
});

test("parseCsvRow splits plain rows", () => {
  assert.deepEqual(parseCsvRow("a,b,c"), ["a", "b", "c"]);
});

test("parseCsvRow handles quoted commas and doubled quotes", () => {
  assert.deepEqual(parseCsvRow('"a,b","c""d"'), ["a,b", 'c"d']);
});

test("parsePowerShellCsv counts malformed quotes without losing the next row", () => {
  const text = [
    '"Name","Path"',
    '"truncated","unterminated',
    '"closed"suffix,"path"',
    'literal"quote,"path"',
    '"valid","C:\\path, with comma"',
  ].join("\n");
  assert.deepEqual(parsePowerShellCsv(text, ["name", "path"]), {
    records: [{ name: "valid", path: "C:\\path, with comma" }],
    skipped: 3,
  });
});

test("parseCsvRow returns null for empty rows", () => {
  assert.equal(parseCsvRow(""), null);
  assert.equal(parseCsvRow("   "), null);
});

test("parseCsv skips empty lines and counts nothing", () => {
  const { rows, skipped } = parseCsv("a,b\n\nc,d\n", { header: false });
  assert.equal(rows.length, 2);
  assert.equal(skipped, 0);
});

test("parseCsv drops the header when asked", () => {
  const { rows } = parseCsv('Name,Path\n"tool.exe","C:\\x\\tool.exe"\n', { header: true });
  assert.deepEqual(rows, [["tool.exe", "C:\\x\\tool.exe"]]);
});

test("parsePowerShellCsv maps columns and skips wrong arity", () => {
  const text = '"Name","Path"\n"tool.exe","C:\\x\\tool.exe"\n"bad"\n"n2",\n';
  const { records, skipped } = parsePowerShellCsv(text, ["name", "path"]);
  assert.equal(records.length, 2);
  assert.equal(records[0].name, "tool.exe");
  assert.equal(records[1].path, "");
  assert.equal(skipped, 1);
});

test("parsePowerShellCsv tolerates empty output", () => {
  const { records } = parsePowerShellCsv("", ["name"]);
  assert.deepEqual(records, []);
});

test("windowsBasename and windowsDirname", () => {
  assert.equal(windowsBasename("C:\\a\\b\\Tool.exe"), "Tool.exe");
  assert.equal(windowsBasename("Tool.exe"), "Tool.exe");
  assert.equal(windowsBasename("C:\\a\\b\\tool.exe\""), "tool.exe");
  assert.equal(windowsDirname("C:\\a\\b\\Tool.exe"), "C:\\a\\b\\");
  assert.equal(windowsDirname("Tool.exe"), "");
});

test("wildcardMatch is exact without '*'", () => {
  assert.ok(wildcardMatch("Tool.exe", "tool.exe"));
  assert.ok(!wildcardMatch("Tool.exe", "toolx.exe"));
});

test("wildcardMatch supports '*' runs", () => {
  assert.ok(wildcardMatch("AnyDesk-*", "anydesk-4321"));
  assert.ok(wildcardMatch("screenconnect*.exe", "ScreenConnect.ClientService.exe"));
  assert.ok(!wildcardMatch("anydesk-*", "teamviewer"));
});

test("typicalDirPrefix rejects unanchored patterns", () => {
  assert.equal(typicalDirPrefix("*\\Anywhere\\"), null);
  assert.equal(typicalDirPrefix("tool.exe"), null);
  assert.equal(typicalDirPrefix(""), null);
});

test("typicalDirPrefix anchors drive and %var% patterns", () => {
  assert.equal(typicalDirPrefix("C:\\Program Files\\Tool\\*"), "c:\\program files\\tool\\");
  assert.equal(typicalDirPrefix("%programdata%\\Tool\\"), "%programdata%\\tool\\");
  assert.equal(typicalDirPrefix("C:\\Temp\\tool*.exe"), "c:\\temp\\");
});

test("expandWinVars maps the documented table", () => {
  assert.equal(expandWinVars("%ProgramData%\\X\\"), "c:\\programdata\\x\\");
  assert.equal(expandWinVars("%WINDIR%\\a"), "c:\\windows\\a");
  assert.equal(expandWinVars("C:\\x"), "c:\\x");
  assert.equal(expandWinVars("%unknown%\\x"), "%unknown%\\x");
});

test("isTypicalInstallPath matches anchored tool patterns", () => {
  const catalog = loadCatalog("test/fixtures/catalog-mini.json");
  const tool = catalog.tools.find((t) => t.id === "synthrmm");
  assert.ok(isTypicalInstallPath("C:\\Program Files\\SynthRMM\\synthrmm.exe", tool));
  assert.ok(!isTypicalInstallPath("C:\\Custom\\SynthRMM\\synthrmm.exe", tool));
});

test("isUserWritablePath covers the documented narrow list", () => {
  assert.ok(isUserWritablePath("C:\\Users\\a\\AppData\\Local\\Temp\\x\\agent.exe"));
  assert.ok(isUserWritablePath("C:\\Users\\Public\\agent.exe"));
  assert.ok(isUserWritablePath("C:\\Users\\a\\Downloads\\agent.exe"));
  assert.ok(!isUserWritablePath("C:\\Program Files\\agent.exe"));
  assert.ok(!isUserWritablePath("C:\\Users\\a\\AppData\\Roaming\\AnyDesk\\anydesk.exe"));
});

test("ikey trims and lowercases", () => {
  assert.equal(ikey("  Tool.EXE "), "tool.exe");
});

test("clip truncates long evidence", () => {
  assert.equal(clip("x".repeat(400)), `${"x".repeat(299)}…`);
  assert.equal(clip("short"), "short");
});

test("extractServiceExecutable and windowsBasename handle NTFS ADS suffixes", () => {
  const exe = extractServiceExecutable("C:\\Users\\Public\\agent.exe:hidden --service");
  assert.equal(exe, "C:\\Users\\Public\\agent.exe:hidden");
  assert.equal(windowsBasename(exe), "agent.exe");
  assert.equal(windowsBasename("C:agent.exe:stream"), "C:agent.exe");
});

test("expandWinVars strips NT prefixes, expands user/temp vars, and collapses dot segments", () => {
  assert.equal(expandWinVars("\\??\\C:\\Program Files\\Tool\\agent.exe"), "c:\\program files\\tool\\agent.exe");
  assert.equal(expandWinVars("\\\\?\\C:\\Program Files\\Tool\\agent.exe"), "c:\\program files\\tool\\agent.exe");
  assert.equal(expandWinVars("\\\\?\\UNC\\srv\\share\\a\\..\\b.exe"), "\\\\srv\\share\\b.exe");
  assert.equal(expandWinVars("\\SystemRoot\\System32\\..\\SysWOW64\\tool.exe"), "c:\\windows\\syswow64\\tool.exe");
  assert.equal(expandWinVars("%TEMP%\\agent.exe"), "c:\\users\\<user>\\appdata\\local\\temp\\agent.exe");
  assert.equal(expandWinVars("%TMP%\\agent.exe"), "c:\\users\\<user>\\appdata\\local\\temp\\agent.exe");
  assert.equal(expandWinVars("%USERPROFILE%\\Tool\\agent.exe"), "c:\\users\\<user>\\tool\\agent.exe");
  assert.equal(
    expandWinVars("C:\\Program Files\\SynthRMM\\..\\..\\Users\\Public\\evil.exe"),
    "c:\\users\\public\\evil.exe",
  );
});

test("isTypicalInstallPath blocks traversal bypasses and matches user-scoped install dirs safely", () => {
  const catalog = loadCatalog("test/fixtures/catalog-mini.json");
  const synth = catalog.tools.find((t) => t.id === "synthrmm");
  assert.equal(isTypicalInstallPath("C:\\Program Files\\SynthRMM\\..\\..\\Users\\Public\\SynthRMM.exe", synth), false);
  assert.equal(isTypicalInstallPath("\\??\\C:\\Program Files\\SynthRMM\\SynthRMM.exe", synth), true);

  const userTool = {
    id: "userrmm",
    name: "UserRMM",
    artifacts: {
      install_paths: [
        "%APPDATA%\\UserRMM\\",
        "C:\\Users\\*\\AppData\\Local\\Temp\\",
        "C:\\Users\\*\\Downloads\\userrmm.exe",
      ],
    },
  };
  assert.equal(hasTypicalInstallDirs(userTool), true);
  assert.equal(isTypicalInstallPath("C:\\Users\\Alice\\AppData\\Roaming\\UserRMM\\agent.exe", userTool), true);
  assert.equal(isTypicalInstallPath("C:\\Users\\Public\\AppData\\Roaming\\UserRMM\\agent.exe", userTool), false);
  assert.equal(isTypicalInstallPath("C:\\Users\\Alice\\AppData\\Local\\Temp\\agent.exe", userTool), false);
  assert.equal(isTypicalInstallPath("C:\\Users\\Alice\\Downloads\\userrmm.exe", userTool), false);
});

test("isUserWritablePath catches %TEMP%, %TMP%, $Recycle.Bin, and traversal into user-writable dirs", () => {
  assert.equal(isUserWritablePath("%TEMP%\\agent.exe"), true);
  assert.equal(isUserWritablePath("%TMP%\\agent.exe"), true);
  assert.equal(isUserWritablePath("C:\\$Recycle.Bin\\S-1-5-21-1234\\agent.exe"), true);
  assert.equal(isUserWritablePath("C:\\Program Files\\Tool\\..\\..\\Users\\Public\\agent.exe"), true);
  assert.equal(isUserWritablePath("C:\\Temp\\..\\Program Files\\Tool\\agent.exe"), false);
});

test("extractWrappedExecutable extracts targets from Windows command wrappers safely", () => {
  const cases = [
    ['cmd.exe /c "C:\\Temp\\AnyDesk.exe" --silent', { wrapper: "cmd.exe", executable: "C:\\Temp\\AnyDesk.exe" }],
    ['C:\\Windows\\System32\\cmd.exe /c C:\\Program Files\\SynthRMM\\SynthRMM.exe --run', { wrapper: "cmd.exe", executable: "C:\\Program Files\\SynthRMM\\SynthRMM.exe" }],
    ['cmd /c start "" /b "C:\\Users\\Public\\quickrmm_agent.exe"', { wrapper: "cmd.exe", executable: "C:\\Users\\Public\\quickrmm_agent.exe" }],
    ['powershell.exe -NoProfile -WindowStyle Hidden -Command "& \'C:\\Users\\Public\\ScreenConnect.Client.exe\'"', { wrapper: "powershell.exe", executable: "C:\\Users\\Public\\ScreenConnect.Client.exe" }],
    ['pwsh.exe -c "Start-Process -FilePath \'C:\\Temp\\AnyDesk.exe\'"', { wrapper: "pwsh.exe", executable: "C:\\Temp\\AnyDesk.exe" }],
    ['powershell.exe -File "C:\\Temp\\AnyDesk.exe"', { wrapper: "powershell.exe", executable: "C:\\Temp\\AnyDesk.exe" }],
    ['rundll32.exe "C:\\Users\\Public\\AnyDesk.exe",EntryPoint', { wrapper: "rundll32.exe", executable: "C:\\Users\\Public\\AnyDesk.exe" }],
    ['C:\\Windows\\System32\\rundll32.exe C:\\Users\\Public\\rmm_helper.dll,Start', { wrapper: "rundll32.exe", executable: "C:\\Users\\Public\\rmm_helper.dll" }],
    ['wscript.exe //B //Nologo "C:\\Temp\\AnyDesk.exe"', { wrapper: "wscript.exe", executable: "C:\\Temp\\AnyDesk.exe" }],
    ['cscript.exe //Nologo C:\\Temp\\quickrmm_agent.exe', { wrapper: "cscript.exe", executable: "C:\\Temp\\quickrmm_agent.exe" }],
    ['mshta.exe "C:\\Temp\\AnyDesk.exe"', { wrapper: "mshta.exe", executable: "C:\\Temp\\AnyDesk.exe" }],
    ['conhost.exe --headless "C:\\Temp\\quickrmm_agent.exe" --bg', { wrapper: "conhost.exe", executable: "C:\\Temp\\quickrmm_agent.exe" }],
    ['cmd.exe /c powershell.exe -Command "& \'C:\\Temp\\AnyDesk.exe\'"', { wrapper: "cmd.exe -> powershell.exe", executable: "C:\\Temp\\AnyDesk.exe" }],
  ];
  for (const [cmd, expected] of cases) {
    assert.deepEqual(extractWrappedExecutable(cmd), expected, cmd);
  }

  // Non-wrappers and benign wrapper commands without executable targets return null
  for (const benign of [
    '"C:\\Program Files\\SynthRMM\\SynthRMM.exe" --service',
    "cmd.exe",
    "cmd.exe /c dir",
    'powershell.exe -Command "Write-Host \'Checking AnyDesk.exe\'"',
    "powershell.exe -EncodedCommand SQBFAFgA",
    "conhost.exe 0xffffffff -ForceV1",
    "",
    null,
  ]) {
    assert.equal(extractWrappedExecutable(benign), null, String(benign));
  }
});
