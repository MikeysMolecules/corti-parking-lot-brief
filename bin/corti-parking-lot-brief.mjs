#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { buildFromPath, formatHuman, VERSION } from "../src/brief.mjs";
import { clean } from "../src/security.mjs";

function usage() {
  return [
    "corti-parking-lot-brief " + VERSION,
    "Usage: corti-parking-lot-brief <file-or-directory> [options]",
    "",
    "Turns a Corti visit transcript, facts list, or FHIR R4 Bundle into a plain English",
    "patient brief, a voice summary script, and an .ics reminder export.",
    "Shareable output stays locked unless a clinician has signed off.",
    "",
    "Options:",
    "  --json                    print JSON",
    "  --clinician-approved      clinician sign off (boolean flag)",
    "  --clinician-id <id>       clinician identifier",
    "  --approved-at <timestamp> sign off time, ISO 8601 with timezone",
    "  --audience <who>          patient (default) or caregiver",
    "  --caregiver-consent       patient consented to caregiver sharing",
    "  --ics <file>              write the .ics export to a new file (only when unlocked)",
    "  --out-dir <dir>           write brief.txt, voice-script.txt, reminders.ics (only when unlocked)",
    "  --help, --version",
    "",
    "Exit codes: 0 unlocked, 2 locked or blocked, 1 usage or IO error.",
    "",
  ].join("\n");
}

function onPipeError(err) {
  if (err && err.code === "EPIPE") return;
  process.exitCode = 1;
}
process.stdout.on("error", onPipeError);
process.stderr.on("error", onPipeError);

const args = process.argv.slice(2);
const options = Object.create(null);
let json = false;
let target = null;
let icsOut = null;
let outDir = null;
let stop = false;

function failUsage(message) {
  process.exitCode = 1;
  if (json) {
    process.stdout.write(JSON.stringify({ tool: "corti-parking-lot-brief", version: VERSION, status: "ERROR", exit_code: 1, shareable: false, error: clean(message) }) + "\n");
  } else {
    process.stderr.write("corti-parking-lot-brief: " + clean(message) + "\n");
  }
  stop = true;
}

function needValue(i, name) {
  const v = args[i + 1];
  if (v === undefined || v.startsWith("--")) {
    failUsage(name + " needs a value");
    return null;
  }
  return v;
}

for (let i = 0; i < args.length && !stop; i++) {
  const arg = args[i];
  if (arg === "--json") { json = true; continue; }
  if (arg === "--help" || arg === "-h") { process.stdout.write(usage()); process.exitCode = 0; stop = true; continue; }
  if (arg === "--version" || arg === "-v") { process.stdout.write(VERSION + "\n"); process.exitCode = 0; stop = true; continue; }
  if (arg === "--clinician-approved") { options.clinicianApproved = true; continue; }
  if (arg === "--caregiver-consent") { options.caregiverConsent = true; continue; }
  if (arg === "--clinician-id") { const v = needValue(i, arg); if (v !== null) { options.clinicianId = v; i++; } continue; }
  if (arg === "--approved-at") { const v = needValue(i, arg); if (v !== null) { options.approvedAt = v; i++; } continue; }
  if (arg === "--audience") { const v = needValue(i, arg); if (v !== null) { options.audience = v; i++; } continue; }
  if (arg === "--ics") { const v = needValue(i, arg); if (v !== null) { icsOut = v; i++; } continue; }
  if (arg === "--out-dir") { const v = needValue(i, arg); if (v !== null) { outDir = v; i++; } continue; }
  if (arg.startsWith("-")) { failUsage("unknown option " + arg); continue; }
  if (target === null) target = arg;
  else failUsage("only one path is accepted");
}

if (!stop && target === null) failUsage("a file or directory path is required");

function safeOutputPath(p) {
  if (typeof p !== "string" || p.trim() === "") throw new Error("output path is empty");
  if (p.split(/[\\/]/).some((x) => x === "..")) throw new Error("output path traversal is rejected");
  const root = fs.realpathSync(process.cwd());
  const full = path.resolve(root, p);
  const rel = path.relative(root, full);
  if (rel.startsWith("..") || path.isAbsolute(rel)) throw new Error("output path escapes the working directory");
  const parent = fs.realpathSync(path.dirname(full));
  const prel = path.relative(root, parent);
  if (prel.startsWith("..") || path.isAbsolute(prel)) throw new Error("output directory escapes the working directory");
  return path.join(parent, path.basename(full));
}

// Fixed export error messages. Raw fs messages are never printed because they echo absolute paths.
const SAFE_EXPORT_MESSAGES = new Set([
  "output path is empty",
  "output path traversal is rejected",
  "output path escapes the working directory",
  "output directory escapes the working directory",
  "out dir is not a real directory",
]);
const EXPORT_CODE_MESSAGES = new Map([
  ["EEXIST", "output file already exists"],
  ["ENOENT", "output directory does not exist"],
  ["EACCES", "output path is not writable"],
  ["EPERM", "operation not permitted on the output path"],
  ["ELOOP", "output path goes through a symlink loop"],
  ["ENOTDIR", "output directory is not a directory"],
  ["EISDIR", "output path is a directory"],
  ["ENAMETOOLONG", "output path is too long"],
  ["EROFS", "output location is read only"],
  ["ENOSPC", "no space left for the output"],
]);

function exportErrorMessage(err) {
  if (err && typeof err.code === "string" && EXPORT_CODE_MESSAGES.has(err.code)) return EXPORT_CODE_MESSAGES.get(err.code);
  if (err && typeof err.message === "string" && SAFE_EXPORT_MESSAGES.has(err.message)) return err.message;
  return "export failed";
}

function writeNew(file, content) {
  const fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (fs.constants.O_NOFOLLOW || 0), 0o600);
  try {
    fs.writeSync(fd, content);
  } finally {
    fs.closeSync(fd);
  }
}

if (!stop) {
  const wantIcs = icsOut !== null || outDir !== null;
  let result;
  try {
    result = buildFromPath(target, options, { wantIcs });
  } catch {
    result = { tool: "corti-parking-lot-brief", version: VERSION, status: "ERROR", exit_code: 1, shareable: false, reasons: [{ code: "PLB021", message: "input could not be processed" }], brief: null, voiceScript: null, ics: null };
  }
  const single = !Array.isArray(result.results);
  if (wantIcs && result.exit_code === 0) {
    if (!single) {
      result.exit_code = 2;
      result.status = "BLOCKED";
      result.reasons = [{ code: "PLB041", message: "file export needs exactly one visit document" }];
    } else {
      try {
        if (icsOut !== null) writeNew(safeOutputPath(icsOut), result.ics);
        if (outDir !== null) {
          const dir = safeOutputPath(outDir);
          let st = null;
          try { st = fs.lstatSync(dir); } catch { st = null; }
          if (st === null) fs.mkdirSync(dir, { mode: 0o700 });
          else if (st.isSymbolicLink() || !st.isDirectory()) throw new Error("out dir is not a real directory");
          writeNew(path.join(dir, "brief.txt"), result.brief);
          writeNew(path.join(dir, "voice-script.txt"), result.voiceScript);
          writeNew(path.join(dir, "reminders.ics"), result.ics);
        }
        result.exported = true;
      } catch (err) {
        result.exit_code = 1;
        result.status = "ERROR";
        result.exported = false;
        result.reasons = [{ code: "PLB042", message: exportErrorMessage(err) }];
      }
    }
  } else if (wantIcs) {
    result.exported = false;
  }
  process.exitCode = result.exit_code;
  if (json) process.stdout.write(JSON.stringify(result, null, 2) + "\n");
  else process.stdout.write(formatHuman(result));
}
