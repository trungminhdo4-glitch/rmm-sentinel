// parse.mjs — pure helpers for hostile input parsing (no I/O, no process).
//
// Every parser here is fail-soft: malformed lines are skipped and counted,
// never thrown. The fuzz tests (test/test-fuzz.mjs) hammer all of them with
// mutated inputs; a thrown exception inside parsing is always a bug.

/** Case-insensitive lookup key. */
export function ikey(value) {
  return String(value ?? "").trim().toLowerCase();
}

/**
 * RFC 4180-style CSV line parser for a single logical row.
 * Returns the field array, or null for an empty or malformed row.
 * Handles quoted fields with embedded commas and escaped quotes.
 * Callers supply one physical line at a time.
 */
export function parseCsvRow(line) {
  const fields = [];
  let field = "";
  let inQuotes = false;
  let closedQuote = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"') {
        if (line[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
          closedQuote = true;
        }
      } else {
        field += ch;
      }
      continue;
    }
    if (ch === ",") {
      fields.push(field);
      field = "";
      closedQuote = false;
      continue;
    }
    if (closedQuote) return null;
    if (ch === '"') {
      if (field !== "") return null;
      inQuotes = true;
      continue;
    }
    field += ch;
  }
  if (inQuotes) return null;
  fields.push(field);
  // a row of whitespace-only fields is blank - callers must not see it as data
  if (fields.every((f) => f.trim() === "")) return null;
  return fields;
}

/**
 * Parse a full CSV document (with or without header row).
 * Returns { rows, skipped } where rows is an array of field arrays.
 */
export function parseCsv(text, { header = false } = {}) {
  const rows = [];
  let skipped = 0;
  if (text === null || text === undefined) return { rows, skipped };
  const lines = String(text).split(/\r?\n/);
  let first = true;
  for (const line of lines) {
    if (line.trim() === "") continue;
    if (header && first) {
      first = false;
      continue;
    }
    first = false;
    const row = parseCsvRow(line);
    if (row === null) {
      skipped++;
      continue;
    }
    rows.push(row);
  }
  return { rows, skipped };
}

/**
 * PowerShell ConvertTo-Csv output for probes with known column order:
 * the header row (if any) is skipped and each record is mapped through
 * `columns` (ordered names). Records with the wrong arity are skipped.
 * Returns { records, skipped } with plain string records.
 */
export function parsePowerShellCsv(text, columns) {
  const { rows, skipped } = parseCsv(text, { header: true });
  const records = [];
  let badArity = skipped;
  for (const row of rows) {
    if (row.length !== columns.length) {
      badArity++;
      continue;
    }
    const rec = {};
    for (let i = 0; i < columns.length; i++) rec[columns[i]] = row[i] ?? "";
    records.push(rec);
  }
  return { records, skipped: badArity };
}

/** Basename of a Windows path ('C:\\a\\b\\Tool.exe' -> 'Tool.exe'). Strips trailing quotes and NTFS ADS ':stream'. */
export function windowsBasename(path) {
  const s = String(path ?? "");
  const trimmed = s.replace(/"+$/, "");
  const idx = Math.max(trimmed.lastIndexOf("\\"), trimmed.lastIndexOf("/"));
  let base = idx >= 0 ? trimmed.slice(idx + 1) : trimmed;
  const adsStart = /^[a-z]:/i.test(base) ? 2 : 0;
  const colon = base.indexOf(":", adsStart);
  if (colon > adsStart) base = base.slice(0, colon);
  return base;
}

/**
 * Executable part of a Win32_Service PathName command line. Quoted paths end
 * at the closing quote. Unquoted paths may contain spaces, so they end at the
 * first executable extension (with optional NTFS ADS suffix) that is followed
 * by whitespace or the end; with no such extension the whole string is kept,
 * because the boundary is unknown.
 */
export function extractServiceExecutable(pathname) {
  let command = String(pathname ?? "").trim();
  if (command.startsWith('"')) {
    const end = command.indexOf('"', 1);
    if (end >= 0) return command.slice(1, end).trim();
    command = command.slice(1).trimStart();
  }
  return command.match(/^.+?\.(?:exe|com|bat|cmd|sys|dll|scr)(?::[^\s"]+)?(?=\s|$)/i)?.[0] ?? command;
}

/** Directory part of a Windows path including the trailing separator. */
export function windowsDirname(path) {
  const s = String(path ?? "");
  const trimmed = s.replace(/"+$/, "");
  const idx = Math.max(trimmed.lastIndexOf("\\"), trimmed.lastIndexOf("/"));
  return idx > 0 ? trimmed.slice(0, idx + 1) : "";
}

/**
 * Wildcard matcher for catalog artifact values. Only '*' is a wildcard
 * (any run of any character), everything else is literal. Case-insensitive.
 */
export function wildcardMatch(pattern, value) {
  const p = ikey(pattern);
  const v = ikey(value);
  if (!p) return false;
  if (!p.includes("*")) return p === v;
  const re = new RegExp(
    `^${p.split("*").map(escapeRe).join("[\\s\\S]*")}$`,
  );
  return re.test(v);
}

function escapeRe(s) {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Normalize a catalog install-path pattern to a lowercase literal prefix
 * usable with startsWith semantics. Returns null for patterns that are too
 * loose to anchor a "typical location" decision (leading '*' wildcards,
 * relative patterns, bare executable names).
 *
 * %VAR% tokens in the documented table are kept as-is (they still anchor a
 * prefix in the caller's comparison, which normalizes both sides through
 * expandWinVars first).
 */
const GENERIC_ROOT_PREFIXES = new Set([
  "c:\\",
  "c:\\program files\\",
  "c:\\program files (x86)\\",
  "c:\\programdata\\",
  "c:\\users\\",
  "c:\\users\\public\\",
  "c:\\users\\<user>\\",
  "c:\\users\\<user>\\appdata\\",
  "c:\\users\\<user>\\appdata\\local\\",
  "c:\\users\\<user>\\appdata\\roaming\\",
  "c:\\users\\<user>\\appdata\\local\\temp\\",
  "c:\\users\\<user>\\downloads\\",
  "c:\\users\\<user>\\desktop\\",
  "c:\\windows\\",
  "c:\\windows\\system32\\",
  "c:\\windows\\system32\\tasks\\",
  "%programfiles%\\",
  "%programfiles(x86)%\\",
  "%programdata%\\",
  "%windir%\\",
  "%systemroot%\\",
  "%public%\\",
  "%userprofile%\\",
  "%appdata%\\",
  "%localappdata%\\",
  "%temp%\\",
  "%tmp%\\",
]);

function normalizeSlashes(s) {
  const fwd = String(s ?? "").replace(/\//g, "\\");
  // Preserve leading UNC \\ if present, collapse duplicate internal backslashes.
  if (fwd.startsWith("\\\\")) return "\\\\" + fwd.slice(2).replace(/\\+/g, "\\");
  return fwd.replace(/\\+/g, "\\");
}

function collapseDotSegments(p) {
  if (!p.includes(".")) return p;
  const trailingSlash = p.endsWith("\\");
  let root = "";
  let rest = p;
  if (/^[a-z]:\\/.test(p)) {
    root = p.slice(0, 3);
    rest = p.slice(3);
  } else if (p.startsWith("\\\\")) {
    const m = /^(\\\\[^\\]+\\[^\\]+\\)/.exec(p);
    if (!m) return p;
    root = m[1];
    rest = p.slice(root.length);
  } else if (p.startsWith("\\")) {
    root = "\\";
    rest = p.slice(1);
  }
  const stack = [];
  for (const seg of rest.split("\\")) {
    if (seg === "" || seg === ".") continue;
    if (seg === "..") {
      if (stack.length > 0 && stack[stack.length - 1] !== "..") stack.pop();
      else if (!root) stack.push("..");
    } else {
      stack.push(seg);
    }
  }
  if (!stack.length) return root || (trailingSlash ? "\\" : "");
  return root + stack.join("\\") + (trailingSlash ? "\\" : "");
}

export function typicalDirPrefix(pattern) {
  const p = normalizeSlashes(pattern);
  if (!p) return null;
  let lower = p.toLowerCase();
  if (lower.startsWith("*") || lower.startsWith("\\")) return null;
  // bare filename patterns ("tool.exe", "tool*.exe") cannot anchor a dir
  if (/^[a-z0-9][a-z0-9._*-]*\.exe$/.test(lower)) return null;
  // Preserve user-scoped catalog patterns like C:\Users\*\AppData\Roaming\Tool\*
  if (lower.startsWith("c:\\users\\*\\")) {
    lower = "c:\\users\\<user>\\" + lower.slice("c:\\users\\*\\".length);
  }
  let prefix = lower;
  const star = prefix.indexOf("*");
  if (star >= 0) prefix = prefix.slice(0, star);
  // drop a trailing partial segment: a prefix must end at a separator
  if (!prefix.endsWith("\\")) {
    const idx = prefix.lastIndexOf("\\");
    if (idx < 0) return null;
    prefix = prefix.slice(0, idx + 1);
  }
  if (prefix.length < 4) return null;
  // Never collapse to a generic OS/program/user-profile root — otherwise evil
  // binaries in unrelated subdirectories would suppress RS-SIG-001 / RS-SIG-004.
  if (GENERIC_ROOT_PREFIXES.has(prefix) || GENERIC_ROOT_PREFIXES.has(expandWinVars(prefix))) return null;
  return prefix;
}

/**
 * Expand a small, documented set of Windows environment variables and NT path
 * prefixes in a path string, and collapse '.' / '..' segments so traversal
 * cannot spoof an anchored install prefix. Unknown variables are left untouched.
 */
export function expandWinVars(path) {
  const table = {
    "%programdata%": "c:\\programdata",
    "%programfiles%": "c:\\program files",
    "%programfiles(x86)%": "c:\\program files (x86)",
    "%appdata%": "c:\\users\\<user>\\appdata\\roaming",
    "%localappdata%": "c:\\users\\<user>\\appdata\\local",
    "%userprofile%": "c:\\users\\<user>",
    "%temp%": "c:\\users\\<user>\\appdata\\local\\temp",
    "%tmp%": "c:\\users\\<user>\\appdata\\local\\temp",
    "%windir%": "c:\\windows",
    "%systemroot%": "c:\\windows",
    "%public%": "c:\\users\\public",
  };
  let out = normalizeSlashes(path).toLowerCase();
  if (out.startsWith("\\\\?\\unc\\")) out = "\\\\" + out.slice(8);
  else if (out.startsWith("\\\\?\\") || out.startsWith("\\??\\")) out = out.slice(4);
  if (out === "\\systemroot" || out.startsWith("\\systemroot\\")) {
    out = "c:\\windows" + out.slice(11);
  }
  for (const [k, v] of Object.entries(table)) {
    if (out === k || out.startsWith(k + "\\")) out = v + out.slice(k.length);
  }
  return collapseDotSegments(out);
}

function normalizeUserSegment(expanded) {
  const m = /^c:\\users\\([^\\]+)\\(.*)$/.exec(expanded);
  if (!m || m[1] === "public") return expanded;
  return `c:\\users\\<user>\\${m[2]}`;
}

/** Does `entry` define at least one anchored typical install directory? */
export function hasTypicalInstallDirs(entry) {
  const dirs = entry?.artifacts?.typical_dirs?.length
    ? entry.artifacts.typical_dirs
    : (entry?.artifacts?.install_paths ?? []);
  return dirs.some((pattern) => typicalDirPrefix(pattern) !== null);
}

/**
 * Does `path` sit inside the tool's typical install locations?
 * `entry` is a catalog tool; only anchored patterns count (see
 * typicalDirPrefix). Generic 'Program Files' roots are deliberately NOT
 * treated as typical on their own - a vendor binary in a custom Program
 * Files subdirectory is exactly what RS-SIG-001 wants to flag.
 */
export function isTypicalInstallPath(path, entry) {
  const dirs = entry?.artifacts?.typical_dirs?.length
    ? entry.artifacts.typical_dirs
    : (entry?.artifacts?.install_paths ?? []);
  if (!dirs.length) return false;
  const expanded = expandWinVars(path);
  const userNormalized = normalizeUserSegment(expanded);
  for (const pattern of dirs) {
    const prefix = typicalDirPrefix(pattern);
    if (!prefix) continue;
    const normPrefix = expandWinVars(prefix).replace(/\\+$/, "");
    const candidate = normPrefix.startsWith("c:\\users\\<user>\\") ? userNormalized : expanded;
    if (candidate === normPrefix || candidate.startsWith(normPrefix + "\\")) return true;
  }
  return false;
}

const USER_WRITABLE_SEGMENTS = [
  "\\temp\\",
  "\\tmp\\",
  "\\downloads\\",
  "\\public\\",
  "\\desktop\\",
  "\\recycle\\",
  "\\$recycle.bin\\",
];

/**
 * Is the path inside a user-writable location (the classic "agent dropped
 * by the operator" locations)? Fixed list, deliberately narrow, documented
 * in README: Temp, Downloads, Public, Desktop, Recycle. %APPDATA%\Roaming is
 * excluded on purpose - several legitimate remote-support tools run their
 * user-mode parts from there.
 */
export function isUserWritablePath(path) {
  const expanded = expandWinVars(path);
  return USER_WRITABLE_SEGMENTS.some((seg) => expanded.includes(seg));
}

/** Cap long evidence strings for report hygiene. */
export function clip(value, max = 300) {
  const s = String(value ?? "");
  return s.length <= max ? s : `${s.slice(0, max - 1)}…`;
}
