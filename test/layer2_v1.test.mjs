import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import vm from "node:vm";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { buildFromText, redactPhi } from "../src/brief.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLI = path.join(ROOT, "bin", "corti-parking-lot-brief.mjs");
const APPROVAL = { clinicianApproved: true, clinicianId: "dr-demo-01", approvedAt: "2026-12-26T16:00:00-05:00", visitDate: "2026-12-26" };

function facts(texts, group = "other") {
  return JSON.stringify({ type: "facts", fact: texts.map((text) => ({ text, group })), ...APPROVAL });
}
function transcript(text) {
  return JSON.stringify({ type: "transcript", data: [{ transcript: text }], ...APPROVAL });
}
function bundle(entries) {
  return JSON.stringify({ resourceType: "Bundle", type: "transaction", entry: entries.map((resource) => ({ resource })), ...APPROVAL });
}
function outputs(r) {
  assert.equal(r.exit_code, 0, JSON.stringify(r.reasons));
  assert.equal(r.status, "UNLOCKED");
  return [r.brief || "", r.voiceScript || "", r.ics || ""].join("\n");
}
function assertNoLeak(r, leaks) {
  const all = outputs(r);
  for (const leak of leaks) assert.ok(!all.includes(leak), "leaked " + JSON.stringify(leak));
}
function medReminders(r) {
  return ((r.ics || "").match(/SUMMARY:Medicine reminder/g) || []).length;
}

// ---------- CPB-01 ----------

test("CPB-01 FHIR Patient birthDate and id are redacted in every written form", () => {
  const r = buildFromText(bundle([
    { resourceType: "Patient", id: "pat-998877", birthDate: "1968-03-15", name: [{ given: ["Li"], family: "Wu" }] },
    { resourceType: "Condition", code: { text: "Patient born 1968-03-15 has knee pain" } },
    { resourceType: "Observation", code: { text: "DOB recorded as 1968-03-15; patient pat-998877; Li Wu" }, valueString: "Birthday 03/15/1968 and March 15, 1968" },
  ]));
  assertNoLeak(r, ["1968-03-15", "pat-998877", "Li Wu", "03/15/1968", "March 15, 1968"]);
  const idOnly = buildFromText(bundle([
    { resourceType: "Patient", id: "pat-998877" },
    { resourceType: "Condition", code: { text: "id pat-998877" } },
  ]));
  assertNoLeak(idOnly, ["pat-998877"]);
});

test("CPB-01 Patient resources inside contained are redacted", () => {
  const r = buildFromText(bundle([
    { resourceType: "Condition", code: { text: "Zebediah has knee pain" }, contained: [{ resourceType: "Patient", name: [{ family: "Zebediah" }], birthDate: "1970-01-02" }] },
    { resourceType: "Observation", code: { text: "Seen on 1970-01-02" }, valueString: "ok" },
  ]));
  assertNoLeak(r, ["Zebediah", "1970-01-02"]);
});

test("CPB-01 short names under 3 characters are redacted on word boundaries only", () => {
  const r = buildFromText(bundle([
    { resourceType: "Patient", name: [{ given: ["Li"], family: "Wu" }] },
    { resourceType: "Condition", code: { text: "Li Wu has knee pain. Limit walking." } },
  ]));
  assertNoLeak(r, ["Li Wu"]);
  assert.ok(!/\bLi\b/.test(r.brief));
  assert.ok(!/\bWu\b/.test(r.brief));
  assert.match(r.brief, /Limit walking/);
  const al = buildFromText(bundle([
    { resourceType: "Patient", name: [{ given: ["Al"] }] },
    { resourceType: "Condition", code: { text: "Al also likes walking and alfalfa." } },
  ]));
  assert.ok(!/\bAl\b/.test(outputs(al)));
  assert.match(al.brief, /alfalfa/);

});

test("CPB-01 nine digit SSN after a label is redacted", () => {
  assertNoLeak(buildFromText(facts(["SSN 123456789 on file.", "Social security number 123456789."])), ["123456789"]);
});

test("CPB-01 DOB wording variants are redacted", () => {
  assertNoLeak(buildFromText(facts(["DOB recorded as 03/15/1968.", "Birthday is 03/15/1968.", "Patient born 1968-03-15."])), ["03/15/1968", "1968-03-15"]);
});

test("CPB-01 phone with no space after the area code parenthesis is redacted", () => {
  assertNoLeak(buildFromText(facts(["Call (555)010-2233.", "Phone (555)0102233."])), ["010-2233", "0102233"]);
});

test("CPB-01 soft hyphens and Unicode dashes do not hide identifiers", () => {
  assertNoLeak(buildFromText(facts(["SSN 123\u00ad-45-6789.", "Call 555\u00ad-010-2233.", "Email pat\u00ad@example.com.", "SSN 123\u201145\u20116789."])), ["6789", "010-2233", "example.com"]);
  assert.equal(redactPhi("SSN 123\u00ad-45-6789"), "SSN [SSN REDACTED]");
  assert.equal(redactPhi("pat\u200b@example.com").includes("example.com"), false);
});

// ---------- CPB-02 ----------

test("CPB-02 redaction of an about 860 KB valid document finishes well under 1 second", () => {
  const docs = [
    facts(Array.from({ length: 44 }, (_, i) => "eyJ".repeat(6500) + " pain " + i)),
    facts(Array.from({ length: 44 }, (_, i) => "1".repeat(19000) + " pain " + i)),
    facts(Array.from({ length: 44 }, (_, i) => "a@".repeat(9000) + " pain " + i)),
    facts(Array.from({ length: 44 }, (_, i) => "a.".repeat(9000) + "b@ pain " + i)),
  ];
  assert.ok(Buffer.byteLength(docs[0]) > 850000 && Buffer.byteLength(docs[0]) < 900000, "size " + Buffer.byteLength(docs[0]));
  for (const doc of docs) {
    const t0 = performance.now();
    const r = buildFromText(doc);
    const ms = performance.now() - t0;
    assert.equal(r.status, "UNLOCKED", JSON.stringify(r.reasons));
    assert.ok(ms < 1000, "took " + ms.toFixed(1) + " ms");
  }
});

test("CPB-02 linear email and JWT patterns still redact real values", () => {
  const jwt = "eyJ" + "a".repeat(12) + "." + "b".repeat(12) + "." + "c".repeat(12);
  const out = redactPhi("Mail pat.one+x@example.co.uk or first.last@example.com token " + jwt + " end.");
  assert.ok(!out.includes("example.co.uk"));
  assert.ok(!out.includes("first.last@example.com"));
  assert.ok(!out.includes(jwt));
});

// ---------- CPB-03 ----------

test("CPB-03 stopped or inactive FHIR medications never create medicine reminders", () => {
  for (const status of ["stopped", "cancelled", "entered-in-error", "draft", "unknown", "on-hold", "completed"]) {
    const r = buildFromText(bundle([{ resourceType: "MedicationRequest", status, medicationCodeableConcept: { text: "Warfarin 5 mg" } }]));
    outputs(r);
    assert.equal(medReminders(r), 0, status);
    assert.ok(!(r.ics || "").includes("VALARM"), status);
    if (status !== "entered-in-error") assert.match(r.brief, /Warfarin 5 mg/, status);
  }
  const stopped = buildFromText(bundle([{ resourceType: "MedicationRequest", status: "stopped", medicationCodeableConcept: { text: "Warfarin 5 mg" } }]));
  assert.equal(stopped.icsEvents, 0);
  assert.match(stopped.brief, /Stopped: Warfarin 5 mg/);
  assert.match(stopped.brief, /Medicines and schedule/);
  const active = buildFromText(bundle([{ resourceType: "MedicationRequest", status: "active", medicationCodeableConcept: { text: "Warfarin 5 mg" } }]));
  assert.equal(medReminders(active), 1);
  const stmt = buildFromText(bundle([{ resourceType: "MedicationStatement", status: "not-taken", medicationCodeableConcept: { text: "Aspirin 81 mg" } }]));
  assert.equal(medReminders(stmt), 0);
});

test("CPB-03 transcript and fact stop wording is surfaced without a daily reminder", () => {
  const r = buildFromText(transcript("We stopped your warfarin. Start aspirin daily. Do not stop taking metformin. Discontinue lisinopril. Hold the ibuprofen. Stop taking naproxen."));
  outputs(r);
  assert.match(r.brief, /Stopped or on hold: We stopped your warfarin/);
  assert.match(r.brief, /Discontinue lisinopril/);
  assert.match(r.brief, /Hold the ibuprofen/);
  const desc = [...(r.ics || "").matchAll(/DESCRIPTION:([^\r\n]*)/g)].map((m) => m[1]);
  for (const bad of ["warfarin", "lisinopril", "ibuprofen", "naproxen"]) {
    assert.ok(!desc.some((d) => d.toLowerCase().includes(bad) && !d.startsWith("Medicine reminder")), "reminder for " + bad + ": " + desc.join(" | "));
  }
  assert.equal(medReminders(r), 2);
  assert.ok((r.ics || "").includes("Start aspirin daily."));
  assert.ok((r.ics || "").includes("Do not stop taking metformin."));
  const f = buildFromText(facts(["Warfarin stopped.", "Stop taking amlodipine."], "medication"));
  outputs(f);
  assert.equal(medReminders(f), 0);
  assert.match(f.brief, /Warfarin stopped/);
});

// ---------- CPB-04 ----------

test("CPB-04 voice script keeps warning symptoms when the summary is long", () => {
  const routine = Array.from({ length: 40 }, (_, i) => "Routine note number " + i + " about the visit today.").join(" ");
  const r = buildFromText(transcript(routine + " Go to the emergency room if you have chest pain or trouble breathing."));
  outputs(r);
  assert.match(r.brief, /chest pain/);
  assert.match(r.voiceScript, /chest pain or trouble breathing/);
  assert.ok(r.voiceWords <= 140, "voice words " + r.voiceWords);
});

// ---------- CPB-05 ----------

test("CPB-05 capped sections say that items were left out", () => {
  const ten = Array.from({ length: 30 }, (_, i) => "Go to the emergency room if you have warning symptom number " + i + ".").join(" ");
  const r = buildFromText(transcript(ten));
  outputs(r);
  assert.match(r.brief, /More items were left out/);
  const many = Array.from({ length: 15 }, (_, i) => "Routine detail item " + i + " was discussed.").join(" ");
  const m = buildFromText(transcript(many));
  assert.match(m.brief, /Routine detail item 11/);
  assert.match(m.brief, /More items were left out/);
  const ten2 = Array.from({ length: 10 }, (_, i) => "Go to the emergency room if you have warning symptom number " + i + ".").join(" ");
  const t2 = buildFromText(transcript(ten2));
  assert.match(t2.brief, /warning symptom number 9/);
});

// ---------- CPB-06 ----------

test("CPB-06 export errors never echo filesystem paths", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "plb-exp-"));
  try {
    fs.copyFileSync(path.join(ROOT, "fixtures", "streams-approved.json"), path.join(dir, "a.json"));
    fs.writeFileSync(path.join(dir, "symout.ics"), "x");
    const a = spawnSync(process.execPath, [CLI, "a.json", "--ics", "symout.ics", "--json"], { cwd: dir, encoding: "utf8" });
    assert.equal(a.status, 1);
    const ja = JSON.parse(a.stdout);
    assert.equal(ja.reasons[0].code, "PLB042");
    assert.equal(ja.reasons[0].message, "output file already exists");
    const b = spawnSync(process.execPath, [CLI, "a.json", "--ics", "nodir/x.ics", "--json"], { cwd: dir, encoding: "utf8" });
    assert.equal(b.status, 1);
    assert.equal(JSON.parse(b.stdout).reasons[0].message, "output directory does not exist");
    for (const out of [a.stdout + a.stderr, b.stdout + b.stderr]) {
      assert.ok(!out.includes(dir), "path leaked");
      assert.ok(!out.includes("EEXIST") && !out.includes("ENOENT"));
    }
    const h = spawnSync(process.execPath, [CLI, "a.json", "--ics", "symout.ics"], { cwd: dir, encoding: "utf8" });
    assert.ok(!h.stdout.includes(dir));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// ---------- CPB-07 ----------

test("CPB-07 GitHub, Slack, and Google style tokens are redacted", () => {
  assertNoLeak(buildFromText(facts(["Token ghp_abcdefghijklmnopqrstuvwxyz1234.", "Key AIzaSyA-1234567890abcdefghijklmnopqrstuv.", "Slack " + "xox" + "b-1234567890-abcdefghij and " + "github_" + "pat_11ABCDEFG0abcdefghijkl."])), ["ghp_", "AIza", "xoxb-", "github_pat_"]);
});

// ---------- CPB-08 ----------

function loadDemo() {
  const html = fs.readFileSync(path.join(ROOT, "demo", "index.html"), "utf8");
  const a = html.indexOf("<script>") + 8;
  const b = html.lastIndexOf("<" + String.fromCharCode(92) + "/script>");
  const script = html.slice(a, b).replace(/\}\)\(\);\s*(?![\s\S])/, "globalThis.__fx = FIXTURES; globalThis.__render = render; })();");
  return (name, approvedAt) => {
    const els = {};
    const mk = (id) => (els[id] ||= { id, textContent: "", value: "", checked: false, children: [], appendChild(c) { this.children.push(c); }, addEventListener() {} });
    mk("approved").checked = true;
    mk("clinician").value = "dr-demo-01";
    mk("approvedAt").value = approvedAt;
    mk("audience").value = "patient";
    mk("fixture").value = name;
    const ctx = { document: { getElementById: mk, createElement: () => ({ textContent: "" }) }, console };
    vm.createContext(ctx);
    vm.runInContext(script, ctx);
    ctx.__render();
    return { brief: els.brief.textContent, voice: els.voice.textContent, ics: els.ics.textContent, fixture: ctx.__fx[name], names: Object.keys(ctx.__fx) };
  };
}

test("CPB-08 demo brief, voice, and calendar preview match the CLI export", () => {
  const demo = loadDemo();
  const approvedAt = APPROVAL.approvedAt;
  const names = demo("Streams transcript", approvedAt).names;
  assert.equal(names.length, 3);
  const norm = (x) => (x || "").replace(/\r\n/g, "\n").trim();
  for (const name of names) {
    const d = demo(name, approvedAt);
    const r = buildFromText(JSON.stringify({ visit: d.fixture, clinicianApproved: true, clinicianId: "dr-demo-01", approvedAt }));
    assert.equal(r.status, "UNLOCKED", name);
    assert.equal(norm(d.brief), norm(r.brief), name + " brief");
    assert.equal(norm(d.voice), norm(r.voiceScript), name + " voice");
    const stripUid = (x) => norm(x).replace(/UID:[^\n]*/g, "UID:x");
    assert.equal(stripUid(d.ics), stripUid(r.ics), name + " ics");
    for (const ev of d.ics.split("BEGIN:VEVENT").slice(1)) {
      assert.match(ev, /UID:[0-9a-f]{32}@corti-parking-lot-brief/);
      assert.match(ev, /DTSTAMP:\d{8}T\d{6}Z/);
    }
  }
  const factsDemo = demo("Facts with PHI to redact", approvedAt);
  assert.match(factsDemo.ics, /DTSTART;VALUE=DATE:20270125/);
  assert.match(factsDemo.ics, /DTEND;VALUE=DATE:20270126/);
});

// ---------- CPB-09 ----------

test("CPB-09 seven digit phones with a call cue, highway addresses, and PO boxes are redacted", () => {
  const r = buildFromText(facts(["Call 555-2233.", "Lives at 4500 Highway 9.", "Mail to PO Box 1234.", "Send to P.O. Box 77."]));
  assertNoLeak(r, ["555-2233", "Highway 9", "Box 1234", "Box 77"]);
  const plain = buildFromText(facts(["Record 44556677."]));
  assert.match(outputs(plain), /44556677/);
});
