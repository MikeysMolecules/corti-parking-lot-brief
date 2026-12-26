import { createHash } from "node:crypto";
import {
  VERSION, RETENTION_HEADER_NAME, RETENTION_HEADER_VALUE,
  isObject, hasOwn, parseJsonStrict, splitJsonl, loadPath, clean, InputError,
} from "./security.mjs";

export { VERSION };

// ---------- date helpers ----------

const END = String.fromCharCode(36);
const DATE_RE = new RegExp("^(\\d{4})-(\\d{2})-(\\d{2})" + END);
const DATETIME_RE = new RegExp(
  "^(\\d{4})-(\\d{2})-(\\d{2})T(\\d{2}):(\\d{2}):(\\d{2})(?:\\.\\d{1,9})?(Z|[+-]\\d{2}:\\d{2})" + END,
);

function daysInMonth(y, m) {
  return [31, (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0 ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][m - 1] ?? 0;
}

export function validDateParts(y, m, d) {
  if (!Number.isInteger(y) || !Number.isInteger(m) || !Number.isInteger(d)) return false;
  if (y < 1900 || y > 2200) return false;
  if (m < 1 || m > 12) return false;
  return d >= 1 && d <= daysInMonth(y, m);
}

export function parseDate(value) {
  if (typeof value !== "string") return null;
  const m = DATE_RE.exec(value);
  if (!m) return null;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  if (!validDateParts(y, mo, d)) return null;
  return { y, m: mo, d };
}

export function parseTimestamp(value) {
  if (typeof value !== "string") return null;
  const m = DATETIME_RE.exec(value);
  if (!m) return null;
  const y = Number(m[1]);
  const mo = Number(m[2]);
  const d = Number(m[3]);
  if (!validDateParts(y, mo, d)) return null;
  const hh = Number(m[4]);
  const mi = Number(m[5]);
  const ss = Number(m[6]);
  if (hh > 23 || mi > 59 || ss > 59) return null;
  const tz = m[7];
  if (tz !== "Z") {
    const oh = Number(tz.slice(1, 3));
    const om = Number(tz.slice(4, 6));
    if (oh > 14 || om > 59) return null;
  }
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) return null;
  return { y, m: mo, d, ms };
}

export function validFhirDateTime(value) {
  if (typeof value !== "string") return false;
  if (/^\d{4}(?![\s\S])/.test(value)) return true;
  const ym = /^(\d{4})-(\d{2})(?![\s\S])/.exec(value);
  if (ym) return Number(ym[2]) >= 1 && Number(ym[2]) <= 12;
  if (parseDate(value)) return true;
  return parseTimestamp(value) !== null;
}

function pad(n, w = 2) {
  return String(n).padStart(w, "0");
}

function dateToUtcMs(p) {
  return Date.UTC(p.y, p.m - 1, p.d);
}

function addDays(p, days) {
  const dt = new Date(dateToUtcMs(p) + days * 86400000);
  return { y: dt.getUTCFullYear(), m: dt.getUTCMonth() + 1, d: dt.getUTCDate() };
}

function addMonths(p, months) {
  const total = p.y * 12 + (p.m - 1) + months;
  const y = Math.floor(total / 12);
  const m = (total % 12) + 1;
  const d = Math.min(p.d, daysInMonth(y, m));
  return { y, m, d };
}

function fmtDate(p) {
  return pad(p.y, 4) + pad(p.m) + pad(p.d);
}

function utcStamp(ms) {
  const dt = new Date(ms);
  return (
    pad(dt.getUTCFullYear(), 4) + pad(dt.getUTCMonth() + 1) + pad(dt.getUTCDate()) + "T" +
    pad(dt.getUTCHours()) + pad(dt.getUTCMinutes()) + pad(dt.getUTCSeconds()) + "Z"
  );
}

// ---------- redaction ----------

const REGEX_SPECIALS = new Set([".", "*", "+", "?", "^", "{", "}", "(", ")", "|", "[", "]", "\\"]);

function escapeRegex(text) {
  let out = "";
  for (const ch of text) out += REGEX_SPECIALS.has(ch) ? "\\" + ch : ch;
  return out;
}

// Invisible format characters (soft hyphen, zero width, word joiner, bidi marks, BOM)
// and Unicode dash or minus characters are normalized before any pattern runs, so an
// identifier split by an invisible character or written with a Unicode dash is still matched.
function normalizeForRedaction(text) {
  let out = "";
  for (const ch of String(text)) {
    const c = ch.codePointAt(0);
    if (c === 0x00ad || c === 0x034f || c === 0x061c || c === 0x180e) continue;
    if (c >= 0x200b && c <= 0x200f) continue;
    if (c >= 0x2060 && c <= 0x2064) continue;
    if (c === 0xfeff) continue;
    if ((c >= 0x2010 && c <= 0x2015) || c === 0x2212 || c === 0xfe58 || c === 0xfe63 || c === 0xff0d) {
      out += "-";
      continue;
    }
    out += ch;
  }
  return out.normalize("NFKC");
}

const DATE_VALUE = "(?:\\d{1,4}[\\/.-]\\d{1,2}[\\/.-]\\d{1,4}|[A-Z][a-z]+ \\d{1,2},? \\d{4}|\\d{1,2} [A-Z][a-z]+,? \\d{4})";

// Every pattern is linear: unbounded runs either carry a leading boundary so a match
// attempt cannot restart inside a run, or are length bounded.
const REDACTIONS = [
  [/\b\d{3}-\d{2}-\d{4}\b/g, "[SSN REDACTED]"],
  [/\b\d{3} \d{2} \d{4}\b/g, "[SSN REDACTED]"],
  [/\b(?:SSN|S\.S\.N\.|social security(?: number| no\.?| #)?)\s*(?:is|was|:|#|number|no\.?)?\s*\d{9}\b/gi, "[SSN REDACTED]"],
  [/\b(?:MRN|medical record(?: number| no\.?)?|record number|chart number)\s*(?:is|:|#|number)?\s*[A-Za-z0-9-]{3,}/gi, "[MRN REDACTED]"],
  [new RegExp("\\b(?:DOB|D\\.O\\.B\\.|date of birth|birth ?date|birthday|born)\\b\\s*(?:on|is|was|recorded as|listed as|given as|as|:|=)?\\s*" + DATE_VALUE, "gi"), "[DOB REDACTED]"],
  [/Bearer\s+[A-Za-z0-9._~+\/-]{1,4096}=*/gi, "Bearer [SECRET REDACTED]"],
  [/(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, "[SECRET REDACTED]"],
  [/\b(?:sk|pk|rk)[-_](?:live|test)?[-_]?[A-Za-z0-9]{16,}/g, "[SECRET REDACTED]"],
  [/\bAKIA[0-9A-Z]{16}\b/g, "[SECRET REDACTED]"],
  [/(?<![A-Za-z0-9_])(?:gh[pousr]_|github_pat_|xox[abprs]-|AIza)[A-Za-z0-9_-]{10,}/g, "[SECRET REDACTED]"],
  [/\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|password|passwd|secret)\b\s*[:=]\s*["']?[^\s"',;]+/gi, "[SECRET REDACTED]"],
  [/(?:\+?1[\s.-]?)?\(\d{3}\)[\s.-]?\d{3}[\s.-]?\d{4}\b/g, "[PHONE REDACTED]"],
  [/(?:\+?1[\s.-]?)?\b\d{3}[\s.-]\d{3}[\s.-]\d{4}\b/g, "[PHONE REDACTED]"],
  [/\b\d{10}\b/g, "[PHONE REDACTED]"],
  [/\b(?:call|called|calling|phone|telephone|tel|dial|text|reach)\b(?:\s+(?:us|me|the office|the clinic|your clinic|back|at|on|number|no\.?|:|#)){0,3}\s*\(?\d{3}\)?[-.\s]\d{4}\b/gi, "[PHONE REDACTED]"],
  [/(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,8}\.[A-Za-z]{2,24}(?![A-Za-z0-9-])/g, "[EMAIL REDACTED]"],
  [/\b\d{1,6}\s+(?:[A-Za-z]+\s+){1,3}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Place|Pl|Terrace|Parkway|Pkwy|Circle|Cir)\b\.?(?:\s+(?:Apt|Apartment|Suite|Unit)\.?\s*[A-Za-z0-9-]+)?/gi, "[ADDRESS REDACTED]"],
  [/\b\d{1,6}\s+(?:(?:North|South|East|West|N|S|E|W)\.?\s+)?(?:Highway|Hwy|Route|Rte|Rt|County Road|State Road|Farm Road)\b\.?\s*(?:No\.?\s*)?\d{1,5}[A-Za-z]?\b/gi, "[ADDRESS REDACTED]"],
  [/\b(?:P\.?\s?O\.?\s+Box|Post Office Box)\s*#?\s*\d{1,8}\b/gi, "[ADDRESS REDACTED]"],
];

function isWordChar(ch) {
  return ch !== undefined && /[\p{L}\p{N}_]/u.test(ch);
}

// Replace a literal on word boundaries, scanning linearly (indexOf, no regex backtracking).
function replaceLiteral(text, lit, replacement) {
  const hay = text.toLowerCase();
  const needle = lit.toLowerCase();
  if (!needle) return text;
  let out = "";
  let from = 0;
  for (;;) {
    const at = hay.indexOf(needle, from);
    if (at < 0) break;
    const before = at > 0 ? text[at - 1] : undefined;
    const afterIdx = at + needle.length;
    const after = afterIdx < text.length ? text[afterIdx] : undefined;
    const leftOk = !(isWordChar(needle[0]) && isWordChar(before));
    const rightOk = !(isWordChar(needle[needle.length - 1]) && isWordChar(after));
    if (leftOk && rightOk) {
      out += text.slice(from, at) + replacement;
      from = afterIdx;
    } else {
      out += text.slice(from, at + 1);
      from = at + 1;
    }
  }
  return out + text.slice(from);
}

export function redactPhi(text, extraLiterals = []) {
  let out = normalizeForRedaction(text);
  const lits = [];
  for (const lit of extraLiterals) {
    if (typeof lit !== "string") continue;
    const l = normalizeForRedaction(lit).trim();
    if (l.length >= 2) lits.push(l);
  }
  // Longest first so a full name is replaced before its parts.
  lits.sort((a, b) => b.length - a.length);
  for (const lit of lits) out = replaceLiteral(out, lit, "[IDENTIFIER REDACTED]");
  for (const [re, rep] of REDACTIONS) out = out.replace(re, rep);
  return out;
}

// ---------- document shape ----------

const META_KEYS = new Set([
  "clinicianApproved", "clinicianId", "approvedAt", "caregiverConsent", "audience", "visitDate", "visit",
]);
const ENVELOPE_CONTENT_KEYS = ["transcript", "facts", "fact", "bundle", "resourceType", "data", "entry", "context", "transcripts"];

const SEGMENT_KEYS = new Set([
  "id", "transcript", "text", "delimiterBefore", "time", "final", "speakerId", "participant", "channel", "start", "end", "speaker",
]);
const FACT_KEYS = new Set(["id", "text", "group", "groupId", "isDiscarded", "source", "createdAt", "updatedAt"]);

class Block extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

function block(code, message) {
  throw new Block(code, message);
}

function keysOf(obj) {
  return Object.keys(obj);
}

function looksLikeSegment(v) {
  if (!isObject(v)) return false;
  if (typeof v.transcript === "string") return true;
  if (typeof v.text === "string" && !hasOwn(v, "group") && (hasOwn(v, "channel") || hasOwn(v, "start") || hasOwn(v, "speakerId") || hasOwn(v, "participant"))) return true;
  return false;
}

function looksLikeFact(v) {
  return isObject(v) && typeof v.text === "string" && !looksLikeSegment(v);
}

function checkSegment(seg, where) {
  if (!isObject(seg)) block("PLB003", where + " segment is not an object");
  for (const k of keysOf(seg)) {
    if (!SEGMENT_KEYS.has(k)) block("PLB004", where + " segment has an unknown key");
  }
  const hasTranscript = hasOwn(seg, "transcript");
  const hasText = hasOwn(seg, "text");
  if (hasTranscript && hasText) block("PLB005", where + " segment has both transcript and text");
  if (!hasTranscript && !hasText) block("PLB003", where + " segment has no transcript text");
  const t = hasTranscript ? seg.transcript : seg.text;
  if (typeof t !== "string") block("PLB003", where + " segment text is not a string");
  if (hasOwn(seg, "delimiterBefore")) {
    const d = seg.delimiterBefore;
    if (typeof d !== "string") block("PLB003", where + " delimiterBefore is not a string");
    if (!(d === "" || d === " " || d === "\u00A0")) block("PLB003", where + " delimiterBefore is not a documented separator");
  }
  if (hasOwn(seg, "final") && typeof seg.final !== "boolean") block("PLB003", where + " final is not a boolean");
  if (hasOwn(seg, "speakerId") && (typeof seg.speakerId !== "number" || !Number.isInteger(seg.speakerId))) block("PLB003", where + " speakerId is not an integer");
  if (hasOwn(seg, "channel") && (typeof seg.channel !== "number" || !Number.isInteger(seg.channel) || seg.channel < 0)) block("PLB003", where + " channel is not a non negative integer");
  if (hasOwn(seg, "participant")) {
    if (!isObject(seg.participant)) block("PLB003", where + " participant is not an object");
    for (const k of keysOf(seg.participant)) if (k !== "channel") block("PLB004", where + " participant has an unknown key");
    if (hasOwn(seg.participant, "channel") && (typeof seg.participant.channel !== "number" || !Number.isInteger(seg.participant.channel))) block("PLB003", where + " participant channel is not an integer");
  }
  if (hasOwn(seg, "time")) {
    if (!isObject(seg.time)) block("PLB003", where + " time is not an object");
    for (const k of keysOf(seg.time)) if (k !== "start" && k !== "end") block("PLB004", where + " time has an unknown key");
    for (const k of ["start", "end"]) {
      if (hasOwn(seg.time, k) && (typeof seg.time[k] !== "number" || !Number.isFinite(seg.time[k]) || seg.time[k] < 0)) block("PLB003", where + " time " + k + " is not a non negative number");
    }
  }
  for (const k of ["start", "end"]) {
    if (hasOwn(seg, k) && (typeof seg[k] !== "number" || !Number.isFinite(seg[k]) || seg[k] < 0)) block("PLB003", where + " " + k + " is not a non negative number");
  }
  if (hasOwn(seg, "id") && typeof seg.id !== "string") block("PLB003", where + " segment id is not a string");
  if (hasOwn(seg, "speaker") && typeof seg.speaker !== "string") block("PLB003", where + " speaker is not a string");
  return { text: t, delimiterBefore: hasOwn(seg, "delimiterBefore") ? seg.delimiterBefore : null, final: hasOwn(seg, "final") ? seg.final : true };
}

function joinSegments(segs, where) {
  const parts = [];
  for (const seg of segs) {
    const s = checkSegment(seg, where);
    if (!s.final) continue;
    if (parts.length > 0) {
      const delim = s.delimiterBefore === null ? " " : s.delimiterBefore;
      parts.push(delim === "\u00A0" ? " " : delim);
    }
    parts.push(s.text);
  }
  return parts.join("").replace(/\u00A0/g, " ").replace(/\s+/g, " ").trim();
}

function checkFact(f, where) {
  if (!isObject(f)) block("PLB003", where + " fact is not an object");
  for (const k of keysOf(f)) if (!FACT_KEYS.has(k)) block("PLB004", where + " fact has an unknown key");
  if (typeof f.text !== "string") block("PLB003", where + " fact text is not a string");
  if (hasOwn(f, "group") && typeof f.group !== "string") block("PLB003", where + " fact group is not a string");
  if (hasOwn(f, "groupId") && typeof f.groupId !== "string") block("PLB003", where + " fact groupId is not a string");
  if (hasOwn(f, "isDiscarded") && typeof f.isDiscarded !== "boolean") block("PLB003", where + " fact isDiscarded is not a boolean");
  if (hasOwn(f, "source") && typeof f.source !== "string") block("PLB003", where + " fact source is not a string");
  if (hasOwn(f, "id") && typeof f.id !== "string") block("PLB003", where + " fact id is not a string");
  for (const k of ["createdAt", "updatedAt"]) {
    if (hasOwn(f, k) && f[k] !== null && parseTimestamp(f[k]) === null) block("PLB012", where + " fact " + k + " is not a valid timestamp");
  }
  return { text: f.text.replace(/\s+/g, " ").trim(), group: typeof f.group === "string" ? f.group.toLowerCase() : "", discarded: f.isDiscarded === true };
}

function checkSegmentArray(arr, where) {
  if (!Array.isArray(arr)) block("PLB003", where + " must be an array");
  if (arr.length === 0) block("PLB006", where + " is empty");
  return arr;
}

function checkFactArray(arr, where) {
  if (!Array.isArray(arr)) block("PLB003", where + " must be an array");
  if (arr.length === 0) block("PLB006", where + " is empty");
  return arr.map((f) => checkFact(f, where));
}

// ---------- FHIR ----------

const FHIR_KNOWN = new Set([
  "Patient", "Encounter", "Condition", "Observation", "Procedure", "AllergyIntolerance", "FamilyMemberHistory",
  "MedicationRequest", "MedicationStatement", "CarePlan", "Appointment", "ServiceRequest", "Immunization",
  "DiagnosticReport", "DocumentReference", "Practitioner", "Organization", "RelatedPerson", "Goal", "CareTeam",
]);

function codeText(cc) {
  if (cc === undefined) return "";
  if (!isObject(cc)) block("PLB003", "FHIR code is not an object");
  if (hasOwn(cc, "text")) {
    if (typeof cc.text !== "string") block("PLB003", "FHIR code text is not a string");
    if (cc.text.trim() !== "") return cc.text.trim();
  }
  if (hasOwn(cc, "coding")) {
    if (!Array.isArray(cc.coding)) block("PLB003", "FHIR coding is not an array");
    for (const c of cc.coding) {
      if (!isObject(c)) block("PLB003", "FHIR coding entry is not an object");
      if (hasOwn(c, "display")) {
        if (typeof c.display !== "string") block("PLB003", "FHIR coding display is not a string");
        if (c.display.trim() !== "") return c.display.trim();
      }
    }
  }
  return "";
}

function statusCode(v, where) {
  if (v === undefined) return "";
  if (typeof v === "string") return v;
  if (isObject(v)) {
    if (hasOwn(v, "coding")) {
      if (!Array.isArray(v.coding)) block("PLB003", where + " coding is not an array");
      for (const c of v.coding) {
        if (!isObject(c)) block("PLB003", where + " coding entry is not an object");
        if (hasOwn(c, "code")) {
          if (typeof c.code !== "string") block("PLB003", where + " code is not a string");
          return c.code;
        }
      }
    }
    if (hasOwn(v, "text") && typeof v.text !== "string") block("PLB003", where + " text is not a string");
    return "";
  }
  block("PLB003", where + " has the wrong type");
}

function patientLiterals(p) {
  const lits = [];
  const str = (v, what) => {
    if (typeof v !== "string") block("PLB003", what + " is not a string");
    lits.push(v);
  };
  if (hasOwn(p, "name")) {
    if (!Array.isArray(p.name)) block("PLB003", "Patient name is not an array");
    for (const n of p.name) {
      if (!isObject(n)) block("PLB003", "Patient name entry is not an object");
      if (hasOwn(n, "text")) str(n.text, "Patient name text");
      if (hasOwn(n, "family")) str(n.family, "Patient family name");
      if (hasOwn(n, "given")) {
        if (!Array.isArray(n.given)) block("PLB003", "Patient given name is not an array");
        for (const g of n.given) str(g, "Patient given name");
      }
    }
  }
  if (hasOwn(p, "birthDate")) {
    if (typeof p.birthDate !== "string") block("PLB003", "Patient birthDate is not a string");
    const bd = p.birthDate.trim();
    if (bd) {
      lits.push(bd);
      const m = /^(\d{4})(?:-(\d{2})(?:-(\d{2}))?)?(?!\d)/.exec(bd);
      if (m && m[2] && m[3]) {
        const y = m[1];
        const mo = m[2];
        const d = m[3];
        const moN = String(Number(mo));
        const dN = String(Number(d));
        for (const sep of ["/", "-", "."]) {
          lits.push(mo + sep + d + sep + y);
          lits.push(moN + sep + dN + sep + y);
          lits.push(d + sep + mo + sep + y);
        }
        lits.push(mo + d + y);
        const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
        const mn = MONTHS[Number(mo) - 1];
        if (mn) {
          lits.push(mn + " " + dN + ", " + y);
          lits.push(mn + " " + dN + " " + y);
          lits.push(dN + " " + mn + " " + y);
        }
      }
    }
  }
  if (hasOwn(p, "id")) {
    if (typeof p.id !== "string") block("PLB003", "Patient id is not a string");
    if (p.id.trim()) lits.push(p.id.trim());
  }
  const listField = (field, sub, what) => {
    if (!hasOwn(p, field)) return;
    if (!Array.isArray(p[field])) block("PLB003", what + " is not an array");
    for (const item of p[field]) {
      if (!isObject(item)) block("PLB003", what + " entry is not an object");
      if (!hasOwn(item, sub)) continue;
      if (sub === "line") {
        if (!Array.isArray(item.line)) block("PLB003", "Patient address line is not an array");
        for (const l of item.line) str(l, "Patient address line");
      } else str(item[sub], what + " value");
    }
  };
  listField("telecom", "value", "Patient telecom");
  listField("address", "line", "Patient address");
  listField("identifier", "value", "Patient identifier");
  return lits;
}

// Medication statuses that must never produce a "take this" reminder.
const MED_INACTIVE_REQUEST = new Map([
  ["stopped", "Stopped: "],
  ["cancelled", "Cancelled: "],
  ["on-hold", "On hold: "],
  ["completed", "Completed course, do not restart unless told: "],
  ["draft", "Not confirmed as active, check with your clinician: "],
  ["unknown", "Status unknown, check with your clinician: "],
]);
const MED_INACTIVE_STATEMENT = new Map([
  ["stopped", "Stopped: "],
  ["on-hold", "On hold: "],
  ["completed", "Completed course, do not restart unless told: "],
  ["not-taken", "Not taken: "],
  ["cancelled", "Cancelled: "],
  ["unknown", "Status unknown, check with your clinician: "],
]);

function inactiveMedLabel(rt, status) {
  if (typeof status !== "string") return "";
  const map = rt === "MedicationStatement" ? MED_INACTIVE_STATEMENT : MED_INACTIVE_REQUEST;
  return map.get(status) || "";
}

const NEGATED_STOP_RE = /\b(?:do not|don't|dont|never|not to|should not|shouldn't|must not|no need to)\s+(?:\w+\s+){0,2}?(?:stop|discontinue|hold|quit|cease)\b|\b(?:continue|keep|resume)\s+(?:\w+\s+){0,2}?(?:taking|using)\b/i;
const STOP_MED_RE = /\b(?:stop|stops|stopped|stopping|discontinue|discontinued|discontinuing|quit|hold|holding|held|cease|no longer (?:take|taking|use|using)|came off|taken off|weaned off)\b/i;

export function isStoppedMedicationText(text) {
  const t = String(text);
  if (NEGATED_STOP_RE.test(t)) return false;
  return STOP_MED_RE.test(t);
}

function dosageText(r) {
  const out = [];
  for (const field of ["dosageInstruction", "dosage"]) {
    if (!hasOwn(r, field)) continue;
    if (!Array.isArray(r[field])) block("PLB003", field + " is not an array");
    for (const d of r[field]) {
      if (!isObject(d)) block("PLB003", field + " entry is not an object");
      if (hasOwn(d, "text")) {
        if (typeof d.text !== "string") block("PLB003", "dosage text is not a string");
        out.push(d.text.trim());
      }
    }
  }
  return out.filter(Boolean).join("; ");
}

// Collect identifier literals from Patient resources inside contained arrays, at any depth.
function collectContainedPatients(node, literals, depth) {
  if (depth > 64) block("PLB010", "contained nesting is deeper than 64");
  if (Array.isArray(node)) {
    for (const x of node) collectContainedPatients(x, literals, depth + 1);
    return;
  }
  if (!isObject(node)) return;
  if (hasOwn(node, "contained")) {
    if (!Array.isArray(node.contained)) block("PLB003", "contained is not an array");
    for (const c of node.contained) {
      if (!isObject(c)) block("PLB003", "contained entry is not an object");
      if (c.resourceType === "Patient") literals.push(...patientLiterals(c));
      collectContainedPatients(c, literals, depth + 1);
    }
  }
  for (const k of keysOf(node)) {
    if (k === "contained") continue;
    const v = node[k];
    if (v !== null && typeof v === "object") collectContainedPatients(v, literals, depth + 1);
  }
}

function extractBundle(bundle) {
  if (bundle.resourceType !== "Bundle") block("PLB003", "resourceType is not Bundle");
  if (hasOwn(bundle, "type") && typeof bundle.type !== "string") block("PLB003", "Bundle type is not a string");
  if (hasOwn(bundle, "timestamp") && parseTimestamp(bundle.timestamp) === null) block("PLB012", "Bundle timestamp is not a valid timestamp");
  if (!Array.isArray(bundle.entry)) block("PLB003", "Bundle entry is not an array");
  if (bundle.entry.length === 0) block("PLB006", "Bundle entry is empty");
  const items = [];
  const literals = [];
  let visitDate = null;
  let patients = 0;
  for (const e of bundle.entry) {
    if (!isObject(e)) block("PLB003", "Bundle entry item is not an object");
    if (!isObject(e.resource)) block("PLB003", "Bundle entry resource is not an object");
    const r = e.resource;
    if (typeof r.resourceType !== "string") block("PLB003", "resource resourceType is not a string");
    const rt = r.resourceType;
    collectContainedPatients(r, literals, 0);
    if (hasOwn(r, "status") && typeof r.status !== "string") block("PLB003", rt + " status is not a string");
    if (rt === "Patient") {
      patients++;
      literals.push(...patientLiterals(r));
      continue;
    }
    if (rt === "Encounter") {
      if (hasOwn(r, "period")) {
        if (!isObject(r.period)) block("PLB003", "Encounter period is not an object");
        if (hasOwn(r.period, "start")) {
          if (!validFhirDateTime(r.period.start)) block("PLB012", "Encounter period start is not a valid date");
          const d = parseDate(String(r.period.start).slice(0, 10));
          if (d && !visitDate) visitDate = d;
        }
        if (hasOwn(r.period, "end") && !validFhirDateTime(r.period.end)) block("PLB012", "Encounter period end is not a valid date");
      }
      continue;
    }
    if (rt === "Condition") {
      const text = codeText(r.code);
      const ver = statusCode(r.verificationStatus, "Condition verificationStatus");
      const clin = statusCode(r.clinicalStatus, "Condition clinicalStatus");
      if (!text) continue;
      if (ver === "entered-in-error" || clin === "entered-in-error") continue;
      if (ver === "refuted") items.push({ kind: "changed", text: "Ruled out: " + text });
      else if (clin === "resolved" || clin === "inactive") items.push({ kind: "changed", text: "History: " + text });
      else if (ver === "provisional" || ver === "differential" || ver === "unconfirmed") items.push({ kind: "changed", text: "Possible " + text + " (not confirmed)" });
      else items.push({ kind: "changed", text });
      continue;
    }
    if (rt === "Observation") {
      if (r.status === "entered-in-error" || r.status === "cancelled") continue;
      const name = codeText(r.code);
      let val = "";
      if (hasOwn(r, "valueQuantity")) {
        const q = r.valueQuantity;
        if (!isObject(q)) block("PLB003", "Observation valueQuantity is not an object");
        if (hasOwn(q, "value")) {
          if (typeof q.value !== "number") block("PLB003", "Observation value is not a number");
          val = String(q.value);
        }
        if (hasOwn(q, "unit")) {
          if (typeof q.unit !== "string") block("PLB003", "Observation unit is not a string");
          val += (val ? " " : "") + q.unit;
        }
      } else if (hasOwn(r, "valueString")) {
        if (typeof r.valueString !== "string") block("PLB003", "Observation valueString is not a string");
        val = r.valueString;
      } else if (hasOwn(r, "valueCodeableConcept")) {
        val = codeText(r.valueCodeableConcept);
      }
      if (hasOwn(r, "effectiveDateTime") && !validFhirDateTime(r.effectiveDateTime)) block("PLB012", "Observation effectiveDateTime is not a valid date");
      if (name || val) items.push({ kind: "changed", text: name && val ? name + ": " + val : name || val });
      continue;
    }
    if (rt === "Procedure") {
      if (r.status === "entered-in-error" || r.status === "not-done") continue;
      const text = codeText(r.code);
      if (text) items.push({ kind: "changed", text: "Procedure: " + text });
      continue;
    }
    if (rt === "AllergyIntolerance") {
      const text = codeText(r.code);
      const ver = statusCode(r.verificationStatus, "AllergyIntolerance verificationStatus");
      if (text && ver !== "refuted" && ver !== "entered-in-error") items.push({ kind: "changed", text: "Allergy: " + text });
      continue;
    }
    if (rt === "MedicationRequest" || rt === "MedicationStatement") {
      if (r.status === "entered-in-error") continue;
      let med = "";
      if (hasOwn(r, "medicationCodeableConcept")) med = codeText(r.medicationCodeableConcept);
      else if (hasOwn(r, "medicationReference")) {
        if (!isObject(r.medicationReference)) block("PLB003", "medicationReference is not an object");
        if (hasOwn(r.medicationReference, "display")) {
          if (typeof r.medicationReference.display !== "string") block("PLB003", "medicationReference display is not a string");
          med = r.medicationReference.display;
        }
      }
      const dose = dosageText(r);
      const inactive = inactiveMedLabel(rt, r.status);
      if (inactive) {
        if (med || dose) items.push({ kind: "med_stopped", text: (inactive + (med || "Medicine") + (dose ? ". Previous directions: " + dose : "")).trim() });
        continue;
      }
      if (med || dose) items.push({ kind: "med", text: ((med || "Medicine") + (dose ? ". " + dose : "")).trim() });
      continue;
    }
    if (rt === "CarePlan" || rt === "ServiceRequest") {
      if (r.status === "entered-in-error" || r.status === "revoked") continue;
      const texts = [];
      if (hasOwn(r, "description")) {
        if (typeof r.description !== "string") block("PLB003", rt + " description is not a string");
        texts.push(r.description);
      }
      if (hasOwn(r, "code")) texts.push(codeText(r.code));
      if (hasOwn(r, "activity")) {
        if (!Array.isArray(r.activity)) block("PLB003", "CarePlan activity is not an array");
        for (const a of r.activity) {
          if (!isObject(a)) block("PLB003", "CarePlan activity entry is not an object");
          if (isObject(a.detail) && hasOwn(a.detail, "description")) {
            if (typeof a.detail.description !== "string") block("PLB003", "CarePlan activity description is not a string");
            texts.push(a.detail.description);
          }
        }
      }
      for (const t of texts) if (t && t.trim()) items.push({ kind: "plan", text: t.trim() });
      continue;
    }
    if (rt === "Appointment") {
      if (r.status === "cancelled" || r.status === "entered-in-error") continue;
      let when = "";
      if (hasOwn(r, "start")) {
        if (parseTimestamp(r.start) === null) block("PLB012", "Appointment start is not a valid timestamp");
        when = " on " + r.start.slice(0, 10);
      }
      const desc = hasOwn(r, "description") ? r.description : "";
      if (typeof desc !== "string") block("PLB003", "Appointment description is not a string");
      items.push({ kind: "followup", text: ("Appointment" + when + (desc ? ": " + desc : "")).trim() });
      continue;
    }
    if (!FHIR_KNOWN.has(rt)) block("PLB004", "Bundle contains an unsupported resource type");
  }
  if (patients > 1) block("PLB005", "Bundle has more than one Patient");
  return { items, literals, visitDate };
}

// ---------- payload recognition ----------

function payloadKinds(obj) {
  const kinds = [];
  if (obj.resourceType === "Bundle" || hasOwn(obj, "bundle")) kinds.push("bundle");
  if (obj.type === "transcript" || hasOwn(obj, "transcript") || hasOwn(obj, "transcripts") || hasOwn(obj, "data")) kinds.push("transcript");
  if (obj.type === "facts" || hasOwn(obj, "facts") || hasOwn(obj, "fact")) kinds.push("facts");
  if (hasOwn(obj, "context")) kinds.push("context");
  return kinds;
}

function onlyKeys(obj, allowed, what) {
  for (const k of keysOf(obj)) if (!allowed.includes(k)) block("PLB004", what + " has an unknown key");
}

function extractTranscriptObject(obj) {
  if (hasOwn(obj, "data")) {
    if (hasOwn(obj, "transcript") || hasOwn(obj, "transcripts")) block("PLB005", "transcript document has more than one segment list");
    onlyKeys(obj, ["type", "data", "id"], "transcript message");
    if (hasOwn(obj, "type") && obj.type !== "transcript") block("PLB003", "transcript message type is not transcript");
    if (hasOwn(obj, "id") && typeof obj.id !== "string") block("PLB003", "transcript message id is not a string");
    return joinSegments(checkSegmentArray(obj.data, "transcript data"), "transcript");
  }
  if (hasOwn(obj, "transcript")) {
    if (hasOwn(obj, "transcripts")) block("PLB005", "transcript document has more than one segment list");
    onlyKeys(obj, ["type", "transcript"], "transcript context");
    if (hasOwn(obj, "type") && obj.type !== "transcript") block("PLB003", "transcript context type is not transcript");
    const t = obj.transcript;
    if (typeof t === "string") return t.replace(/\s+/g, " ").trim();
    if (!isObject(t)) block("PLB003", "transcript is not an object or string");
    onlyKeys(t, ["metadata", "transcripts"], "transcript");
    if (hasOwn(t, "metadata")) {
      if (!isObject(t.metadata)) block("PLB003", "transcript metadata is not an object");
      onlyKeys(t.metadata, ["participantsRoles"], "transcript metadata");
      if (hasOwn(t.metadata, "participantsRoles")) {
        if (!Array.isArray(t.metadata.participantsRoles)) block("PLB003", "participantsRoles is not an array");
        for (const p of t.metadata.participantsRoles) {
          if (!isObject(p)) block("PLB003", "participantsRoles entry is not an object");
          onlyKeys(p, ["channel", "role"], "participantsRoles entry");
          if (hasOwn(p, "channel") && (typeof p.channel !== "number" || !Number.isInteger(p.channel))) block("PLB003", "participantsRoles channel is not an integer");
          if (hasOwn(p, "role") && typeof p.role !== "string") block("PLB003", "participantsRoles role is not a string");
        }
      }
    }
    return joinSegments(checkSegmentArray(t.transcripts, "transcripts"), "transcript");
  }
  if (hasOwn(obj, "transcripts")) {
    onlyKeys(obj, ["type", "transcripts", "status", "id", "metadata"], "saved transcript");
    if (hasOwn(obj, "status")) {
      if (typeof obj.status !== "string") block("PLB003", "transcript status is not a string");
      if (obj.status !== "completed") block("PLB007", "saved transcript is not completed");
    }
    return joinSegments(checkSegmentArray(obj.transcripts, "transcripts"), "transcript");
  }
  block("PLB003", "transcript document has no transcript segments");
}

function extractFactsObject(obj) {
  onlyKeys(obj, ["type", "facts", "fact", "id"], "facts document");
  if (hasOwn(obj, "type") && obj.type !== "facts") block("PLB003", "facts document type is not facts");
  const hasFacts = hasOwn(obj, "facts");
  const hasFact = hasOwn(obj, "fact");
  if (hasFacts && hasFact) block("PLB005", "facts document has both facts and fact");
  if (!hasFacts && !hasFact) block("PLB003", "facts document has no facts");
  return checkFactArray(hasFacts ? obj.facts : obj.fact, "facts");
}

function factsToItems(facts) {
  const items = [];
  for (const f of facts) {
    if (f.discarded) continue;
    if (f.text === "") continue;
    const g = f.group;
    if (/plan|follow|instruction|recommend/.test(g)) items.push({ kind: "plan", text: f.text });
    else if (/medication|medicine|drug/.test(g)) items.push({ kind: isStoppedMedicationText(f.text) ? "med_stopped" : "med", text: f.text });
    else if (/allerg/.test(g)) items.push({ kind: "changed", text: "Allergy: " + f.text });
    else items.push({ kind: "changed", text: f.text });
  }
  return items;
}

function extractContext(arr) {
  if (!Array.isArray(arr)) block("PLB003", "context is not an array");
  if (arr.length === 0) block("PLB006", "context is empty");
  const texts = [];
  const facts = [];
  for (const item of arr) {
    if (!isObject(item)) block("PLB003", "context item is not an object");
    if (typeof item.type !== "string") block("PLB003", "context item type is not a string");
    if (item.type === "text") {
      onlyKeys(item, ["type", "text"], "text context item");
      if (typeof item.text !== "string") block("PLB003", "text context item text is not a string");
      texts.push(item.text.replace(/\s+/g, " ").trim());
    } else if (item.type === "transcript") {
      texts.push(extractTranscriptObject(item));
    } else if (item.type === "facts") {
      onlyKeys(item, ["type", "facts"], "facts context item");
      facts.push(...checkFactArray(item.facts, "facts"));
    } else {
      block("PLB003", "context item type is not text, transcript, or facts");
    }
  }
  return { texts, facts };
}

function extractPayload(payload) {
  if (Array.isArray(payload)) {
    if (payload.length === 0) block("PLB006", "document array is empty");
    if (payload.every(looksLikeSegment)) return { texts: [joinSegments(payload, "transcript")], items: [], literals: [], visitDate: null };
    if (payload.every(looksLikeFact)) return { texts: [], items: factsToItems(payload.map((f) => checkFact(f, "facts"))), literals: [], visitDate: null };
    block("PLB005", "top level array is not a single list of transcript segments or facts");
  }
  if (!isObject(payload)) block("PLB003", "document is not an object or array");
  if (keysOf(payload).length === 0) block("PLB006", "document is empty");
  if (hasOwn(payload, "bundle")) {
    onlyKeys(payload, ["bundle", "usageInfo"], "FHIR response");
    if (!isObject(payload.bundle)) block("PLB003", "bundle is not an object");
    const b = extractBundle(payload.bundle);
    return { texts: [], items: b.items, literals: b.literals, visitDate: b.visitDate };
  }
  if (payload.resourceType === "Bundle") {
    const b = extractBundle(payload);
    return { texts: [], items: b.items, literals: b.literals, visitDate: b.visitDate };
  }
  if (hasOwn(payload, "resourceType")) block("PLB003", "resource is not a FHIR Bundle");
  const kinds = payloadKinds(payload);
  if (kinds.length > 1) block("PLB005", "document mixes more than one content container");
  if (kinds.length === 0) block("PLB003", "document is not a Corti transcript, facts list, or FHIR Bundle");
  if (kinds[0] === "context") {
    onlyKeys(payload, ["context", "interactionId", "outputLanguage"], "context document");
    const c = extractContext(payload.context);
    return { texts: c.texts, items: factsToItems(c.facts), literals: [], visitDate: null };
  }
  if (kinds[0] === "transcript") {
    const text = extractTranscriptObject(payload);
    if (text === "") block("PLB006", "transcript has no final text");
    return { texts: [text], items: [], literals: [], visitDate: null };
  }
  const facts = extractFactsObject(payload);
  return { texts: [], items: factsToItems(facts), literals: [], visitDate: null };
}

// ---------- sentence classification ----------

const RED_FLAG_RE = /\b(?:call (?:us|the office|the clinic|911|your doctor|the doctor)|go to (?:the )?(?:emergency|er|hospital)|emergency|911|seek (?:care|help)|warning signs?|red flags?|if you (?:have|develop|notice|feel|experience)|come back if|return if|worsen(?:s|ing)?|gets worse)\b/i;
const MED_RE = /\b(?:take|taking|start|starting|started|stop|stopping|stopped|discontinu\w*|hold|holding|held|increase|increased|decrease|decreased|prescrib\w*|refill\w*|dose|dosage|tablet|capsule|mg|mcg|inhaler|puffs?|medication|medicine)\b/i;
const FOLLOW_RE = /\b(?:follow[ -]?up|come back|return in|see (?:you|us) (?:in|again)|appointment|in \d+ (?:days?|weeks?|months?)|in (?:one|two|three|four|six|a) (?:days?|weeks?|months?)|next (?:week|month)|labs?|blood test|blood work|referral|refer(?:red)?|schedule|recheck|repeat)\b/i;

function splitSentences(text) {
  return text
    .split(/(?<=[.!?])\s+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function classifySentence(s, out) {
  if (RED_FLAG_RE.test(s)) out.redFlags.push(s);
  else if (MED_RE.test(s) || STOP_MED_RE.test(s) || /\bdiscontinu\w*\b/i.test(s)) {
    if (isStoppedMedicationText(s)) out.stoppedMeds.push(s);
    else out.meds.push(s);
  }
  else if (FOLLOW_RE.test(s)) out.followUps.push(s);
  else out.changed.push(s);
}

function classifyText(text, out) {
  for (const s of splitSentences(text)) classifySentence(s, out);
}

function dedupe(list) {
  const seen = new Set();
  const out = [];
  for (const s of list) {
    const k = s.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
    if (!k || seen.has(k)) continue;
    seen.add(k);
    out.push(s);
  }
  return out;
}

const LEFT_OUT = "More items were left out. Ask your clinician to review the full record.";

function capSection(list, n) {
  if (list.length <= n) return list;
  return list.slice(0, n).concat([LEFT_OUT]);
}

function buildSections(extracted) {
  const out = { changed: [], meds: [], stoppedMeds: [], followUps: [], redFlags: [] };
  for (const t of extracted.texts) classifyText(t, out);
  for (const it of extracted.items) {
    const text = it.text.replace(/\s+/g, " ").trim();
    if (!text) continue;
    if (it.kind === "med_stopped") out.stoppedMeds.push(text);
    else if (it.kind === "med") {
      if (isStoppedMedicationText(text)) out.stoppedMeds.push(text);
      else out.meds.push(text);
    }
    else if (it.kind === "plan") classifyText(text, out);
    else if (it.kind === "followup") out.followUps.push(text);
    else out.changed.push(text);
  }
  return {
    changed: capSection(dedupe(out.changed), 12),
    meds: capSection(dedupe(out.meds), 12),
    stoppedMeds: capSection(dedupe(out.stoppedMeds), 12),
    followUps: capSection(dedupe(out.followUps), 12),
    redFlags: capSection(dedupe(out.redFlags), 24),
  };
}

const NONE_CHANGED = "No changes were found in this visit record. Ask your clinician to confirm.";
const NONE_MEDS = "No medicine changes were found in this visit record. Keep taking your medicines as before unless your clinician told you otherwise.";
const NONE_FOLLOW = "No follow up steps were found in this visit record. Ask your clinician if you need a follow up visit.";
const NONE_RED = "No specific warning symptoms were stated in this visit record. Ask your clinician which symptoms should prompt a call.";

function sentenceCase(s) {
  const t = s.trim();
  if (!t) return t;
  const end = /[.!?](?![\s\S])/.test(t) ? "" : ".";
  return t[0].toUpperCase() + t.slice(1) + end;
}

function stoppedLine(s) {
  const t = s.trim();
  if (/^(?:stopped|cancelled|on hold|completed course|not confirmed|status unknown|not taken)\b/i.test(t)) return t + (/[.!?](?![\s\S])/.test(t) ? "" : ".") + " Do not keep taking it unless your clinician tells you to.";
  return "Stopped or on hold: " + t + (/[.!?](?![\s\S])/.test(t) ? "" : ".") + " Do not keep taking it unless your clinician tells you to.";
}

function renderBrief(sections, audience) {
  const lines = [];
  lines.push(audience === "caregiver" ? "Visit summary for the patient and approved caregiver" : "Your visit summary");
  lines.push("");
  lines.push("What changed");
  for (const s of sections.changed.length ? sections.changed : [NONE_CHANGED]) lines.push("- " + sentenceCase(s));
  lines.push("");
  lines.push("Medicines and schedule");
  const stopped = sections.stoppedMeds || [];
  if (sections.meds.length) for (const s of sections.meds) lines.push("- " + sentenceCase(s));
  else if (!stopped.length) lines.push("- " + NONE_MEDS);
  for (const s of stopped) lines.push("- " + sentenceCase(stoppedLine(s)));
  lines.push("");
  lines.push("Follow up steps");
  for (const s of sections.followUps.length ? sections.followUps : [NONE_FOLLOW]) lines.push("- " + sentenceCase(s));
  lines.push("");
  lines.push("Call back if you notice");
  for (const s of sections.redFlags.length ? sections.redFlags : [NONE_RED]) lines.push("- " + sentenceCase(s));
  lines.push("");
  lines.push("Your clinician reviewed and approved this summary. If anything here does not match what your clinician told you, follow your clinician.");
  return lines.join("\n") + "\n";
}

function countWords(text) {
  return text.split(/\s+/).filter(Boolean).length;
}

export const VOICE_MAX_WORDS = 140;

function renderVoice(sections, audience) {
  const intro = audience === "caregiver" ? "Here is the visit summary for the patient and approved caregiver." : "Here is your visit summary.";
  const closing = "Your clinician approved this summary.";
  const trailer = " The written summary has the rest.";
  const section = (label, list, none) => {
    const parts = [label];
    for (const x of list.length ? list : [none]) parts.push(sentenceCase(x));
    return parts;
  };
  // Warning symptoms come first and get a reserved share of the word budget,
  // so a long routine summary can never push them out of the voice script.
  const red = section("Call back if you notice.", sections.redFlags, NONE_RED);
  const stopped = sections.stoppedMeds || [];
  const medsList = sections.meds.concat(stopped.map(stoppedLine));
  const rest = []
    .concat(section("Medicines.", medsList, NONE_MEDS))
    .concat(section("Follow up.", sections.followUps, NONE_FOLLOW))
    .concat(section("What changed.", sections.changed, NONE_CHANGED));
  const wordsOf = (p) => p.split(/\s+/).filter(Boolean);
  const fixed = wordsOf(intro).length + wordsOf(closing).length;
  const budget = VOICE_MAX_WORDS - fixed - wordsOf(trailer.trim()).length;
  const redWords = red.reduce((n, p) => n + wordsOf(p).length, 0);
  const restWords = rest.reduce((n, p) => n + wordsOf(p).length, 0);
  let redBudget = budget;
  let restBudget = budget;
  if (redWords + restWords > budget) {
    const reserve = Math.min(redWords, Math.max(Math.floor(budget / 2), budget - restWords));
    redBudget = reserve;
    restBudget = budget - reserve;
  }
  const take = (parts, limit) => {
    const out = [];
    let used = 0;
    let cut = false;
    for (const p of parts) {
      const w = wordsOf(p);
      if (used + w.length > limit) {
        cut = true;
        break;
      }
      used += w.length;
      out.push(...w);
    }
    return { words: out, cut };
  };
  const a = take(red, redBudget);
  const b = take(rest, restBudget);
  let words = wordsOf(intro).concat(a.words, b.words, wordsOf(closing));
  let script = words.join(" ");
  if (a.cut || b.cut) script += trailer;
  return { script: script + "\n", words: countWords(script), estimatedSeconds: Math.ceil(countWords(script) / 2.5) };
}

// ---------- ICS ----------

export function escapeIcsText(value) {
  let out = "";
  for (const ch of String(value)) {
    const c = ch.charCodeAt(0);
    if (ch === "\\") out += "\\\\";
    else if (ch === ";") out += "\\;";
    else if (ch === ",") out += "\\,";
    else if (ch === "\n" || ch === "\r") out += "\\n";
    else if (c < 0x20 || c === 0x7f) out += " ";
    else out += ch;
  }
  return out;
}

export function foldIcsLine(line) {
  if (Buffer.byteLength(line, "utf8") <= 75) return line;
  const pieces = [];
  let current = "";
  let currentBytes = 0;
  let limit = 75;
  for (const ch of line) {
    const b = Buffer.byteLength(ch, "utf8");
    if (currentBytes + b > limit) {
      pieces.push(current);
      current = "";
      currentBytes = 0;
      limit = 74;
    }
    current += ch;
    currentBytes += b;
  }
  pieces.push(current);
  return pieces.join("\r\n ");
}

const NUM_WORDS = new Map([["one", 1], ["two", 2], ["three", 3], ["four", 4], ["five", 5], ["six", 6], ["seven", 7], ["eight", 8], ["ten", 10], ["twelve", 12], ["a", 1]]);

function followUpOffset(text) {
  const m = /\b(?:in|after)\s+(\d{1,3}|one|two|three|four|five|six|seven|eight|ten|twelve|a)\s+(day|week|month)s?\b/i.exec(text);
  if (m) {
    const n = /^\d+(?![\s\S])/.test(m[1]) ? Number(m[1]) : NUM_WORDS.get(m[1].toLowerCase());
    if (!n || n > 365) return null;
    return { n, unit: m[2].toLowerCase() };
  }
  if (/\bnext week\b/i.test(text)) return { n: 1, unit: "week" };
  if (/\bnext month\b/i.test(text)) return { n: 1, unit: "month" };
  const iso = /\bon (\d{4}-\d{2}-\d{2})\b/.exec(text);
  if (iso && parseDate(iso[1])) return { date: parseDate(iso[1]) };
  return null;
}

function medTimes(text) {
  const t = text.toLowerCase();
  if (/\b(?:twice (?:a|per) day|two times (?:a|per) day|every 12 hours|morning and (?:night|evening))\b/.test(t)) return [[8, 0], [20, 0]];
  if (/\b(?:three times (?:a|per) day|every 8 hours)\b/.test(t)) return [[8, 0], [14, 0], [20, 0]];
  if (/\b(?:four times (?:a|per) day|every 6 hours)\b/.test(t)) return [[8, 0], [12, 0], [16, 0], [20, 0]];
  if (/\b(?:at bedtime|every night|nightly|before bed)\b/.test(t)) return [[21, 0]];
  if (/\bevery morning\b/.test(t)) return [[8, 0]];
  return [[9, 0]];
}

function renderIcs(sections, anchor, stampMs, seed) {
  const lines = [];
  const push = (l) => lines.push(foldIcsLine(l));
  push("BEGIN:VCALENDAR");
  push("VERSION:2.0");
  push("PRODID:-//ISU//corti-parking-lot-brief " + VERSION + "//EN");
  push("CALSCALE:GREGORIAN");
  push("METHOD:PUBLISH");
  let count = 0;
  const uid = (n) => createHash("sha256").update(seed + "|" + n).digest("hex").slice(0, 32) + "@corti-parking-lot-brief";
  const stamp = utcStamp(stampMs);
  sections.meds.forEach((med, i) => {
    medTimes(med).forEach((tm, j) => {
      count++;
      push("BEGIN:VEVENT");
      push("UID:" + uid("med-" + i + "-" + j));
      push("DTSTAMP:" + stamp);
      push("DTSTART:" + fmtDate(anchor) + "T" + pad(tm[0]) + pad(tm[1]) + "00");
      push("RRULE:FREQ=DAILY;COUNT=30");
      push("SUMMARY:" + escapeIcsText("Medicine reminder"));
      push("DESCRIPTION:" + escapeIcsText(med));
      push("BEGIN:VALARM");
      push("ACTION:DISPLAY");
      push("DESCRIPTION:" + escapeIcsText("Medicine reminder"));
      push("TRIGGER:PT0M");
      push("END:VALARM");
      push("END:VEVENT");
    });
  });
  sections.followUps.forEach((f, i) => {
    const off = followUpOffset(f);
    let day = addDays(anchor, 7);
    if (off && off.date) day = off.date;
    else if (off) {
      if (off.unit === "day") day = addDays(anchor, off.n);
      else if (off.unit === "week") day = addDays(anchor, off.n * 7);
      else day = addMonths(anchor, off.n);
    }
    let remind = addDays(day, -1);
    if (dateToUtcMs(remind) < dateToUtcMs(anchor)) remind = anchor;
    count++;
    push("BEGIN:VEVENT");
    push("UID:" + uid("follow-" + i));
    push("DTSTAMP:" + stamp);
    push("DTSTART;VALUE=DATE:" + fmtDate(remind));
    push("DTEND;VALUE=DATE:" + fmtDate(addDays(remind, 1)));
    push("SUMMARY:" + escapeIcsText("Follow up reminder"));
    push("DESCRIPTION:" + escapeIcsText(f));
    push("END:VEVENT");
  });
  push("END:VCALENDAR");
  return { ics: lines.join("\r\n") + "\r\n", events: count };
}

// ---------- approval and consent ----------

const CLINICIAN_ID_RE = new RegExp("^[A-Za-z0-9][A-Za-z0-9._@-]{0,127}" + END);

function readApproval(meta, options, locks, problems) {
  let approved = undefined;
  if (hasOwn(meta, "clinicianApproved")) {
    if (typeof meta.clinicianApproved !== "boolean") problems.push({ code: "PLB030", message: "clinicianApproved must be the boolean true" });
    else approved = meta.clinicianApproved;
  }
  if (options.clinicianApproved !== undefined) {
    if (options.clinicianApproved !== true) problems.push({ code: "PLB030", message: "clinician approval option must be boolean true" });
    else if (approved === false) problems.push({ code: "PLB030", message: "clinician approval conflicts between input and option" });
    else approved = true;
  }
  let clinicianId = undefined;
  if (hasOwn(meta, "clinicianId")) {
    if (typeof meta.clinicianId !== "string") problems.push({ code: "PLB030", message: "clinicianId must be a string" });
    else clinicianId = meta.clinicianId;
  }
  if (options.clinicianId !== undefined) {
    if (typeof options.clinicianId !== "string") problems.push({ code: "PLB030", message: "clinician id option must be a string" });
    else if (clinicianId !== undefined && clinicianId !== options.clinicianId) problems.push({ code: "PLB030", message: "clinicianId conflicts between input and option" });
    else clinicianId = options.clinicianId;
  }
  let approvedAt = undefined;
  if (hasOwn(meta, "approvedAt")) {
    if (typeof meta.approvedAt !== "string") problems.push({ code: "PLB030", message: "approvedAt must be a string" });
    else approvedAt = meta.approvedAt;
  }
  if (options.approvedAt !== undefined) {
    if (typeof options.approvedAt !== "string") problems.push({ code: "PLB030", message: "approved at option must be a string" });
    else if (approvedAt !== undefined && approvedAt !== options.approvedAt) problems.push({ code: "PLB030", message: "approvedAt conflicts between input and option" });
    else approvedAt = options.approvedAt;
  }
  if (approved !== true) locks.push({ code: "PLB031", message: "clinician sign off is required before any shareable output" });
  if (typeof clinicianId !== "string" || !CLINICIAN_ID_RE.test(clinicianId)) {
    locks.push({ code: "PLB032", message: "a non empty clinicianId is required" });
  }
  const ts = approvedAt === undefined ? null : parseTimestamp(approvedAt);
  if (!ts) locks.push({ code: "PLB033", message: "a valid approvedAt timestamp with timezone is required" });
  return { stampMs: ts ? ts.ms : null, clinicianId: typeof clinicianId === "string" ? clinicianId : null, approvedAt: ts ? approvedAt : null };
}

function readConsent(meta, options, locks, problems) {
  let audience = "patient";
  const pick = (v, label) => {
    if (typeof v !== "string" || (v !== "patient" && v !== "caregiver")) {
      problems.push({ code: "PLB034", message: label + " must be patient or caregiver" });
      return undefined;
    }
    return v;
  };
  let fromInput;
  if (hasOwn(meta, "audience")) fromInput = pick(meta.audience, "audience");
  if (options.audience !== undefined) {
    const o = pick(options.audience, "audience option");
    if (fromInput !== undefined && o !== undefined && fromInput !== o) problems.push({ code: "PLB034", message: "audience conflicts between input and option" });
    if (o !== undefined) audience = o;
  } else if (fromInput !== undefined) audience = fromInput;
  let consent;
  if (hasOwn(meta, "caregiverConsent")) {
    if (typeof meta.caregiverConsent !== "boolean") problems.push({ code: "PLB035", message: "caregiverConsent must be a boolean" });
    else consent = meta.caregiverConsent;
  }
  if (options.caregiverConsent !== undefined) {
    if (options.caregiverConsent !== true) problems.push({ code: "PLB035", message: "caregiver consent option must be boolean true" });
    else if (consent === false) problems.push({ code: "PLB035", message: "caregiver consent conflicts between input and option" });
    else consent = true;
  }
  if (audience === "caregiver" && consent !== true) locks.push({ code: "PLB036", message: "caregiver sharing requires caregiverConsent true" });
  return { audience, caregiverConsent: consent === true };
}

function readVisitDate(meta, problems) {
  if (!hasOwn(meta, "visitDate")) return null;
  const d = parseDate(meta.visitDate);
  if (!d) problems.push({ code: "PLB012", message: "visitDate must be a real calendar date YYYY-MM-DD" });
  return d;
}

// ---------- document processing ----------

function baseResult() {
  return {
    tool: "corti-parking-lot-brief",
    version: VERSION,
    retentionHeader: RETENTION_HEADER_NAME + ": " + RETENTION_HEADER_VALUE,
    shareable: false,
    locked: true,
    status: "BLOCKED",
    exit_code: 2,
    reasons: [],
    brief: null,
    voiceScript: null,
    ics: null,
  };
}

function processDocument(doc, options, wantIcs) {
  const res = baseResult();
  const problems = [];
  const locks = [];
  try {
    let payload = doc;
    const meta = Object.create(null);
    if (isObject(doc)) {
      if (hasOwn(doc, "visit")) {
        for (const k of keysOf(doc)) {
          if (!META_KEYS.has(k)) {
            if (ENVELOPE_CONTENT_KEYS.includes(k)) block("PLB005", "document cannot be both an envelope and a visit record");
            block("PLB004", "envelope has an unknown key");
          }
        }
        for (const k of META_KEYS) if (hasOwn(doc, k)) meta[k] = doc[k];
        payload = doc.visit;
        if (payload === null) block("PLB002", "visit is null");
        if (isObject(payload)) {
          for (const k of keysOf(payload)) if (META_KEYS.has(k)) block("PLB005", "visit must not carry approval or envelope keys");
        }
      } else {
        const content = Object.create(null);
        for (const k of keysOf(doc)) {
          if (META_KEYS.has(k)) meta[k] = doc[k];
          else content[k] = doc[k];
        }
        payload = content;
      }
    }
    const extracted = extractPayload(payload);
    const sections = buildSections(extracted);
    const approval = readApproval(meta, options, locks, problems);
    const consent = readConsent(meta, options, locks, problems);
    const vd = readVisitDate(meta, problems);
    if (problems.length) {
      res.status = "BLOCKED";
      res.reasons = problems.concat(locks).map((p) => ({ code: p.code, message: clean(p.message) }));
      return res;
    }
    if (locks.length) {
      res.status = "LOCKED";
      res.audience = consent.audience;
      res.reasons = locks.map((p) => ({ code: p.code, message: clean(p.message) }));
      return res;
    }
    const lits = extracted.literals;
    const red = (s) => redactPhi(s, lits);
    const redSections = {
      changed: sections.changed.map(red),
      meds: sections.meds.map(red),
      stoppedMeds: (sections.stoppedMeds || []).map(red),
      followUps: sections.followUps.map(red),
      redFlags: sections.redFlags.map(red),
    };
    const brief = renderBrief(redSections, consent.audience);
    const voice = renderVoice(redSections, consent.audience);
    let anchor = vd || extracted.visitDate;
    if (!anchor && approval.stampMs !== null) {
      const dt = new Date(approval.stampMs);
      anchor = { y: dt.getUTCFullYear(), m: dt.getUTCMonth() + 1, d: dt.getUTCDate() };
    }
    let ics = null;
    let events = 0;
    if (anchor) {
      const seed = JSON.stringify(redSections) + "|" + fmtDate(anchor);
      const r = renderIcs(redSections, anchor, approval.stampMs, seed);
      ics = r.ics;
      events = r.events;
    }
    res.shareable = true;
    res.locked = false;
    res.status = "UNLOCKED";
    res.exit_code = 0;
    res.audience = consent.audience;
    res.clinicianId = approval.clinicianId;
    res.approvedAt = approval.approvedAt;
    res.brief = brief;
    res.voiceScript = voice.script;
    res.voiceWords = voice.words;
    res.voiceEstimatedSeconds = voice.estimatedSeconds;
    res.sections = redSections;
    if (ics === null) {
      res.icsNote = "no visit date is available for reminders";
      if (wantIcs) {
        res.exit_code = 2;
        res.status = "ICS_UNAVAILABLE";
        res.reasons = [{ code: "PLB040", message: "reminder export needs a visit date" }];
      }
    } else {
      res.ics = ics;
      res.icsEvents = events;
    }
    return res;
  } catch (err) {
    res.status = "BLOCKED";
    res.exit_code = 2;
    if (err instanceof Block) res.reasons = [{ code: err.code, message: clean(err.message) }];
    else res.reasons = [{ code: "PLB001", message: "document could not be processed" }];
    return res;
  }
}

function documentsFromText(text, jsonl) {
  const docs = [];
  if (jsonl) {
    let lines;
    try {
      lines = splitJsonl(text);
    } catch (err) {
      return { error: { code: err.code || "PLB001", message: err.message } };
    }
    for (const l of lines) {
      const p = parseJsonStrict(l.text);
      if (!p.ok) docs.push({ failure: { code: p.code, message: "line " + l.line + ": " + p.message } });
      else docs.push({ doc: p.value });
    }
    return { docs };
  }
  if (Buffer.byteLength(text, "utf8") > 2 * 1024 * 1024) return { error: { code: "PLB010", message: "input is larger than 2 MB" } };
  const p = parseJsonStrict(text);
  if (!p.ok) return { docs: [{ failure: { code: p.code, message: p.message } }] };
  return { docs: [{ doc: p.value }] };
}

function combine(results) {
  if (results.length === 1) return results[0];
  const out = baseResult();
  out.results = results;
  const allOk = results.every((r) => r.exit_code === 0);
  out.exit_code = allOk ? 0 : results.some((r) => r.exit_code === 1) ? 1 : 2;
  out.shareable = results.length > 0 && results.every((r) => r.shareable === true);
  out.locked = !out.shareable;
  out.status = allOk ? "UNLOCKED" : results.some((r) => r.status === "BLOCKED") ? "BLOCKED" : "LOCKED";
  return out;
}

export function buildFromText(text, options = {}, { jsonl = false, wantIcs = false } = {}) {
  const parsed = documentsFromText(text, jsonl);
  if (parsed.error) {
    const r = baseResult();
    r.reasons = [{ code: parsed.error.code, message: clean(parsed.error.message) }];
    return r;
  }
  const results = parsed.docs.map((d) => {
    if (d.failure) {
      const r = baseResult();
      r.reasons = [{ code: d.failure.code, message: clean(d.failure.message) }];
      return r;
    }
    return processDocument(d.doc, options, wantIcs);
  });
  return combine(results);
}

export function buildFromValue(value, options = {}, { wantIcs = false } = {}) {
  let text;
  try {
    text = JSON.stringify(value);
  } catch {
    text = undefined;
  }
  if (typeof text !== "string") {
    const r = baseResult();
    r.reasons = [{ code: "PLB001", message: "input could not be read" }];
    return r;
  }
  return buildFromText(text, options, { wantIcs });
}

export function buildFromPath(target, options = {}, { wantIcs = false, rootDir } = {}) {
  let files;
  try {
    files = loadPath(target, rootDir);
  } catch (err) {
    const r = baseResult();
    r.status = "ERROR";
    r.exit_code = 1;
    r.reasons = [{ code: err instanceof InputError ? err.code : "PLB021", message: clean(err && err.message ? err.message : "path cannot be read") }];
    return r;
  }
  const results = [];
  for (const f of files) {
    const one = buildFromText(f.text, options, { jsonl: f.jsonl, wantIcs });
    if (Array.isArray(one.results)) results.push(...one.results);
    else results.push(one);
  }
  return combine(results);
}

export function formatHuman(result) {
  const lines = [];
  const emit = (r, idx) => {
    const tag = idx === undefined ? "" : "document " + (idx + 1) + " ";
    lines.push(tag + "status=" + r.status + " shareable=" + String(r.shareable));
    for (const reason of r.reasons || []) lines.push("  " + clean(reason.code) + " " + clean(reason.message));
    if (r.shareable && r.brief) {
      lines.push("");
      lines.push(r.brief.trimEnd());
      lines.push("");
      lines.push("Voice summary script");
      lines.push(r.voiceScript.trimEnd());
      if (r.ics) {
        lines.push("");
        lines.push("Calendar reminders");
        lines.push(r.ics.trimEnd());
      } else if (r.icsNote) {
        lines.push("Calendar reminders withheld: " + r.icsNote);
      }
    } else {
      lines.push("  Shareable output is locked. Brief, voice script, and calendar export are withheld.");
    }
  };
  lines.push("corti-parking-lot-brief " + VERSION);
  lines.push(result.retentionHeader);
  if (Array.isArray(result.results)) result.results.forEach((r, i) => emit(r, i));
  else emit(result);
  lines.push("SUMMARY status=" + result.status + " exit=" + result.exit_code + " shareable=" + String(result.shareable));
  return lines.map((l) => l.split("\n").map(clean).join("\n")).join("\n") + "\n";
}
