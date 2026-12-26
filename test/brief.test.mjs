import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import os from "node:os";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { buildFromText, buildFromPath, buildFromValue, escapeIcsText, parseDate, parseTimestamp } from "../src/brief.mjs";
import { parseJsonStrict, PARSE_FAILED } from "../src/security.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLI = path.join(ROOT, "bin", "corti-parking-lot-brief.mjs");
const MCP = path.join(ROOT, "bin", "corti-parking-lot-brief-mcp.mjs");
const APPROVAL = { clinicianApproved: true, clinicianId: "dr-demo-01", approvedAt: "2026-12-26T16:00:00-05:00" };

function tmp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "plb-"));
}

function streams(extra = {}) {
  return {
    type: "transcript",
    data: [
      { transcript: "Your blood pressure is better today.", delimiterBefore: "" },
      { transcript: "We will increase lisinopril to 20 mg once a day.", delimiterBefore: " " },
      { transcript: "Please follow up in two weeks.", delimiterBefore: " " },
      { transcript: "Call us if you feel dizzy.", delimiterBefore: " " },
    ],
    ...extra,
  };
}

function run(args, opts = {}) {
  return spawnSync(process.execPath, [CLI, ...args], { cwd: opts.cwd || ROOT, encoding: "utf8", env: { ...process.env, ...(opts.env || {}) } });
}

function mcp(messages, opts = {}) {
  const input = messages.map((m) => (typeof m === "string" ? m : JSON.stringify(m))).join("\n") + "\n";
  const r = spawnSync(process.execPath, [MCP], { cwd: opts.cwd || ROOT, encoding: "utf8", input });
  return r.stdout.split("\n").filter(Boolean).map((l) => JSON.parse(l));
}

test("approved streams transcript unlocks brief, voice script, and ics", () => {
  const r = buildFromText(JSON.stringify({ visit: streams(), ...APPROVAL, visitDate: "2026-12-26" }));
  assert.equal(r.exit_code, 0);
  assert.equal(r.shareable, true);
  assert.match(r.brief, /What changed/);
  assert.match(r.brief, /blood pressure is better/);
  assert.match(r.brief, /lisinopril/);
  assert.match(r.brief, /two weeks/);
  assert.match(r.brief, /dizzy/);
  assert.ok(r.voiceEstimatedSeconds <= 60);
  assert.match(r.ics, /^BEGIN:VCALENDAR\r\n/);
  assert.match(r.ics, /END:VCALENDAR\r\n(?![\s\S])/);
  assert.equal(r.retentionHeader, "X-Corti-Retention-Policy: none");
});

test("missing approval locks and withholds exports", () => {
  const r = buildFromText(JSON.stringify(streams()));
  assert.equal(r.exit_code, 2);
  assert.equal(r.shareable, false);
  assert.equal(r.status, "LOCKED");
  assert.equal(r.brief, null);
  assert.equal(r.voiceScript, null);
  assert.equal(r.ics, null);
});

for (const bad of ["true", "TRUE", 1, "yes", null, {}, []]) {
  test("truthy non boolean approval stays locked or blocked: " + JSON.stringify(bad), () => {
    const r = buildFromText(JSON.stringify({ ...streams(), clinicianApproved: bad, clinicianId: "dr-demo-01", approvedAt: APPROVAL.approvedAt }));
    assert.equal(r.exit_code, 2);
    assert.equal(r.shareable, false);
    assert.equal(r.brief, null);
  });
}

test("approval true without clinicianId or timestamp stays locked", () => {
  const a = buildFromText(JSON.stringify({ ...streams(), clinicianApproved: true, approvedAt: APPROVAL.approvedAt }));
  assert.equal(a.exit_code, 2);
  assert.ok(a.reasons.some((x) => x.code === "PLB032"));
  const b = buildFromText(JSON.stringify({ ...streams(), clinicianApproved: true, clinicianId: "dr-1" }));
  assert.equal(b.exit_code, 2);
  assert.ok(b.reasons.some((x) => x.code === "PLB033"));
  const c = buildFromText(JSON.stringify({ ...streams(), clinicianApproved: true, clinicianId: "   ", approvedAt: APPROVAL.approvedAt }));
  assert.equal(c.exit_code, 2);
});

test("impossible approval timestamp stays locked", () => {
  const r = buildFromText(JSON.stringify({ ...streams(), ...APPROVAL, approvedAt: "2026-02-30T10:00:00Z" }));
  assert.equal(r.exit_code, 2);
  assert.equal(r.shareable, false);
});

test("timestamp without timezone is not accepted", () => {
  assert.equal(parseTimestamp("2026-12-26T16:00:00"), null);
  assert.equal(parseDate("2026-02-30"), null);
  assert.equal(parseDate("2024-02-29").d, 29);
  assert.equal(parseDate("2025-02-29"), null);
});

test("caregiver audience requires consent", () => {
  const locked = buildFromText(JSON.stringify({ visit: streams(), ...APPROVAL, audience: "caregiver" }));
  assert.equal(locked.exit_code, 2);
  assert.ok(locked.reasons.some((x) => x.code === "PLB036"));
  const truthy = buildFromText(JSON.stringify({ visit: streams(), ...APPROVAL, audience: "caregiver", caregiverConsent: "true" }));
  assert.equal(truthy.exit_code, 2);
  assert.equal(truthy.shareable, false);
  const ok = buildFromText(JSON.stringify({ visit: streams(), ...APPROVAL, audience: "caregiver", caregiverConsent: true }));
  assert.equal(ok.exit_code, 0);
  assert.match(ok.brief, /approved caregiver/);
});

test("PHI and secrets are redacted", () => {
  const doc = {
    type: "facts",
    fact: [
      { text: "SSN 123-45-6789 noted.", group: "other" },
      { text: "MRN 4455667 recorded.", group: "other" },
      { text: "DOB 03/15/1968 confirmed.", group: "other" },
      { text: "Call 555-010-2233 or email pat@example.com.", group: "other" },
      { text: "Lives at 12 Oak Street.", group: "other" },
      { text: "Token api_key=abcdef123456.", group: "other" },
    ],
    ...APPROVAL,
  };
  const r = buildFromText(JSON.stringify(doc));
  assert.equal(r.exit_code, 0);
  for (const leak of ["123-45-6789", "4455667", "03/15/1968", "555-010-2233", "pat@example.com", "12 Oak Street", "abcdef123456"]) {
    assert.ok(!r.brief.includes(leak), "leaked " + leak);
    assert.ok(!r.voiceScript.includes(leak), "voice leaked " + leak);
    assert.ok(!r.ics.includes(leak), "ics leaked " + leak);
  }
});

test("FHIR patient name and identifier are redacted from brief", () => {
  const bundle = {
    resourceType: "Bundle",
    type: "transaction",
    entry: [
      { resource: { resourceType: "Patient", name: [{ family: "Sample", given: ["Pat"] }], identifier: [{ value: "ID998877" }] } },
      { resource: { resourceType: "Condition", code: { text: "Sample has knee pain" } } },
    ],
  };
  const r = buildFromText(JSON.stringify({ visit: bundle, ...APPROVAL }));
  assert.equal(r.exit_code, 0);
  assert.ok(!r.brief.includes("Sample"));
  assert.ok(!r.brief.includes("ID998877"));
});

test("discarded facts are not included", () => {
  const r = buildFromText(JSON.stringify({ type: "facts", fact: [
    { text: "Start metformin 500 mg twice a day.", group: "plan" },
    { text: "Old plan to start insulin.", group: "plan", isDiscarded: true },
  ], ...APPROVAL }));
  assert.equal(r.exit_code, 0);
  assert.ok(!r.brief.includes("insulin"));
});

test("guided documents transcript context works", () => {
  const doc = { type: "transcript", transcript: { metadata: { participantsRoles: [{ channel: 0, role: "clinician" }] }, transcripts: [
    { channel: 0, text: "Start lisinopril 10 mg daily.", start: 100, end: 900 },
    { channel: 0, text: "Follow up in 4 weeks.", start: 1000, end: 1900 },
  ] } };
  const r = buildFromText(JSON.stringify({ visit: doc, ...APPROVAL }));
  assert.equal(r.exit_code, 0);
  assert.match(r.brief, /lisinopril/);
});

test("ics escaping blocks CRLF property injection", () => {
  const injected = escapeIcsText("Take pill\r\nATTENDEE:mailto:evil@example.com");
  assert.ok(!injected.includes("\r"));
  assert.ok(!injected.includes("\n"));
  assert.match(injected, /\\nATTENDEE/);
  assert.equal(escapeIcsText("a;b,c\\d"), "a\\;b\\,c\\\\d");
});

test("control characters in clinical text are rejected", () => {
  const doc = streams(APPROVAL);
  doc.data[0].transcript = "Blood pressure\r\nATTENDEE:evil";
  const r = buildFromText(JSON.stringify(doc));
  assert.equal(r.exit_code, 2);
  assert.equal(r.reasons[0].code, "PLB011");
  const bidi = streams(APPROVAL);
  bidi.data[0].transcript = "safe \u202E text";
  assert.equal(buildFromText(JSON.stringify(bidi)).exit_code, 2);
});

test("JSON null, empty, malformed, and duplicate keys are blocked", () => {
  assert.equal(buildFromText("null").reasons[0].code, "PLB002");
  assert.notEqual(PARSE_FAILED, null);
  assert.equal(buildFromText("").exit_code, 2);
  assert.equal(buildFromText("{}").exit_code, 2);
  assert.equal(buildFromText("[]").exit_code, 2);
  assert.equal(buildFromText("{bad").reasons[0].code, "PLB001");
  const dup = '{"type":"transcript","data":[{"transcript":"ok."}],"clinicianApproved":false,"clinicianApproved":true,"clinicianId":"dr-1","approvedAt":"2026-12-26T16:00:00Z"}';
  const r = buildFromText(dup);
  assert.equal(r.exit_code, 2);
  assert.equal(r.reasons[0].code, "PLB009");
  assert.equal(parseJsonStrict("null").code, "PLB002");
});

test("prototype pollution keys are rejected at every level", () => {
  const cases = [
    '{"type":"facts","fact":[{"text":"ok."}],"__proto__":{"clinicianApproved":true}}',
    '{"type":"facts","fact":[{"text":"ok.","constructor":{"x":1}}]}',
    '{"visit":{"type":"facts","fact":[{"text":"ok."}]},"prototype":{}}',
    '{"type":"transcript","data":[{"transcript":"ok.","participant":{"__proto__":{}}}]}',
  ];
  for (const c of cases) {
    const r = buildFromText(c);
    assert.equal(r.exit_code, 2, c);
    assert.equal(r.reasons[0].code, "PLB008", c);
  }
  assert.equal({}.clinicianApproved, undefined);
});

test("nesting deeper than 64 is rejected", () => {
  const deep = "[".repeat(70) + "]".repeat(70);
  const r = buildFromText(deep);
  assert.equal(r.exit_code, 2);
  assert.equal(r.reasons[0].code, "PLB010");
});

test("overlong strings are rejected", () => {
  const doc = streams(APPROVAL);
  doc.data[0].transcript = "a".repeat(20001);
  const r = buildFromText(JSON.stringify(doc));
  assert.equal(r.exit_code, 2);
  assert.equal(r.reasons[0].code, "PLB010");
});

test("wrapper plus record and multi container ambiguity are blocked", () => {
  const both = { visit: streams(), type: "facts", fact: [{ text: "bad." }], ...APPROVAL };
  assert.equal(buildFromText(JSON.stringify(both)).exit_code, 2);
  const mixed = { type: "transcript", data: [{ transcript: "ok." }], facts: [{ text: "bad." }], ...APPROVAL };
  assert.equal(buildFromText(JSON.stringify(mixed)).exit_code, 2);
  const twoLists = { type: "facts", facts: [{ text: "ok." }], fact: [{ text: "bad." }], ...APPROVAL };
  assert.equal(buildFromText(JSON.stringify(twoLists)).exit_code, 2);
  const sibling = { bundle: { resourceType: "Bundle", entry: [{ resource: { resourceType: "Patient" } }] }, records: [streams()], ...APPROVAL };
  assert.equal(buildFromText(JSON.stringify(sibling)).exit_code, 2);
  const nestedApproval = { visit: { ...streams(), clinicianApproved: true }, clinicianApproved: false };
  assert.equal(buildFromText(JSON.stringify(nestedApproval)).exit_code, 2);
});

test("wrong typed fields are blocked", () => {
  assert.equal(buildFromText(JSON.stringify({ type: "transcript", data: { transcript: "x" }, ...APPROVAL })).exit_code, 2);
  assert.equal(buildFromText(JSON.stringify({ type: "transcript", data: [null], ...APPROVAL })).exit_code, 2);
  assert.equal(buildFromText(JSON.stringify({ type: "transcript", data: [{ transcript: 5 }], ...APPROVAL })).exit_code, 2);
  assert.equal(buildFromText(JSON.stringify({ type: "transcript", data: [{ transcript: "x", final: "yes" }], ...APPROVAL })).exit_code, 2);
  assert.equal(buildFromText(JSON.stringify({ type: "facts", fact: [{ text: "x", isDiscarded: "false" }], ...APPROVAL })).exit_code, 2);
  assert.equal(buildFromText(JSON.stringify({ type: "facts", fact: "x", ...APPROVAL })).exit_code, 2);
  assert.equal(buildFromText(JSON.stringify({ resourceType: "Bundle", entry: [{ resource: null }], ...APPROVAL })).exit_code, 2);
  assert.equal(buildFromText(JSON.stringify(42)).exit_code, 2);
  assert.equal(buildFromText(JSON.stringify("text")).exit_code, 2);
});

test("saved transcript that is not completed is blocked", () => {
  const r = buildFromText(JSON.stringify({ status: "processing", transcripts: [{ text: "partial.", channel: 0 }], ...APPROVAL }));
  assert.equal(r.exit_code, 2);
  assert.equal(r.reasons[0].code, "PLB007");
});

test("JSONL processes each line and blocks a null line", () => {
  const ok = JSON.stringify({ ...streams(), ...APPROVAL });
  const r = buildFromText(ok + "\n" + ok + "\n", {}, { jsonl: true });
  assert.equal(r.exit_code, 0);
  assert.equal(r.results.length, 2);
  const n = buildFromText(ok + "\nnull\n", {}, { jsonl: true });
  assert.equal(n.exit_code, 2);
  assert.equal(n.results[1].reasons[0].code, "PLB002");
  const blank = buildFromText(ok + "\n\n" + ok + "\n", {}, { jsonl: true });
  assert.equal(blank.exit_code, 2);
});

test("impossible visitDate is blocked", () => {
  const r = buildFromText(JSON.stringify({ visit: streams(), ...APPROVAL, visitDate: "2026-02-30" }));
  assert.equal(r.exit_code, 2);
});

test("CLI exit codes and locked output", () => {
  const ok = run(["fixtures/streams-approved.json", "--json"]);
  assert.equal(ok.status, 0);
  assert.equal(JSON.parse(ok.stdout).shareable, true);
  const locked = run(["fixtures/streams-locked.json", "--json"]);
  assert.equal(locked.status, 2);
  const lj = JSON.parse(locked.stdout);
  assert.equal(lj.shareable, false);
  assert.equal(lj.brief, null);
  assert.equal(run(["--help"]).status, 0);
  assert.equal(run([]).status, 1);
  assert.equal(run(["--bogus"]).status, 1);
  assert.equal(run(["fixtures/does-not-exist.json"]).status, 1);
});

test("CLI writes ics only when unlocked and never overwrites", () => {
  const dir = tmp();
  fs.copyFileSync(path.join(ROOT, "fixtures", "streams-approved.json"), path.join(dir, "a.json"));
  fs.copyFileSync(path.join(ROOT, "fixtures", "streams-locked.json"), path.join(dir, "l.json"));
  const locked = run(["l.json", "--ics", "out.ics", "--json"], { cwd: dir });
  assert.equal(locked.status, 2);
  assert.equal(fs.existsSync(path.join(dir, "out.ics")), false);
  const ok = run(["a.json", "--ics", "out.ics"], { cwd: dir });
  assert.equal(ok.status, 0);
  const ics = fs.readFileSync(path.join(dir, "out.ics"), "utf8");
  assert.match(ics, /BEGIN:VCALENDAR\r\n/);
  const again = run(["a.json", "--ics", "out.ics", "--json"], { cwd: dir });
  assert.equal(again.status, 1);
  const escape = run(["a.json", "--ics", "../escape.ics"], { cwd: dir });
  assert.equal(escape.status, 1);
});

test("file safety: traversal, symlink, hardlink, fifo, directory rules", () => {
  const dir = tmp();
  fs.copyFileSync(path.join(ROOT, "fixtures", "streams-approved.json"), path.join(dir, "a.json"));
  assert.equal(run(["../" + path.basename(dir) + "/a.json"], { cwd: dir }).status, 1);
  fs.symlinkSync(path.join(dir, "a.json"), path.join(dir, "link.json"));
  assert.equal(run(["link.json"], { cwd: dir }).status, 1);
  fs.linkSync(path.join(dir, "a.json"), path.join(dir, "hard.json"));
  assert.equal(run(["hard.json"], { cwd: dir }).status, 1);
  fs.unlinkSync(path.join(dir, "hard.json"));
  const fifo = path.join(dir, "pipe.json");
  const mk = spawnSync("mkfifo", [fifo]);
  if (mk.status === 0) assert.equal(run(["pipe.json"], { cwd: dir }).status, 1);

  const scan = path.join(dir, "scan");
  fs.mkdirSync(scan);
  fs.copyFileSync(path.join(dir, "a.json"), path.join(scan, "a.json"));
  assert.equal(run(["scan"], { cwd: dir }).status, 0);
  fs.writeFileSync(path.join(scan, "notes.txt"), "hello");
  assert.equal(run(["scan"], { cwd: dir }).status, 1);
  fs.unlinkSync(path.join(scan, "notes.txt"));
  fs.symlinkSync(path.join(scan, "a.json"), path.join(scan, "s.json"));
  assert.equal(run(["scan"], { cwd: dir }).status, 1);
  fs.unlinkSync(path.join(scan, "s.json"));
  fs.writeFileSync(path.join(scan, "big.json"), JSON.stringify({ pad: "x".repeat(512 * 1024) }));
  assert.equal(run(["scan"], { cwd: dir }).status, 1);
  fs.unlinkSync(path.join(scan, "big.json"));
  for (let i = 0; i < 201; i++) fs.writeFileSync(path.join(scan, "f" + i + ".json"), "{}");
  assert.equal(run(["scan"], { cwd: dir }).status, 1);
});

test("file larger than 2 MB is rejected", () => {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, "big.json"), '{"pad":"' + "x".repeat(2 * 1024 * 1024) + '"}');
  assert.equal(run(["big.json"], { cwd: dir }).status, 1);
});

test("mode 000 file fails closed for non root", { skip: process.getuid && process.getuid() === 0 }, () => {
  const dir = tmp();
  const f = path.join(dir, "locked.json");
  fs.copyFileSync(path.join(ROOT, "fixtures", "streams-approved.json"), f);
  fs.chmodSync(f, 0);
  const r = run(["locked.json"], { cwd: dir });
  fs.chmodSync(f, 0o644);
  assert.equal(r.status, 1);
});

test("MCP lists tools and applies the same gates", () => {
  const out = mcp([
    { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "build_parking_lot_brief", arguments: { input: streams() } } },
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "build_parking_lot_brief", arguments: { input: streams(), clinicianApproved: "true", clinicianId: "dr-1", approvedAt: APPROVAL.approvedAt } } },
    { jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "build_parking_lot_brief", arguments: { input: streams(), ...APPROVAL } } },
    { jsonrpc: "2.0", id: 6, method: "tools/call", params: { name: "export_reminders_ics", arguments: { input: streams() } } },
    { jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: "export_reminders_ics", arguments: { input: streams(), ...APPROVAL } } },
    { jsonrpc: "2.0", id: 8, method: "tools/call", params: { name: "build_parking_lot_brief", arguments: { input: streams(), ...APPROVAL, audience: "caregiver" } } },
    "null",
    { jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "nope", arguments: {} } },
  ]);
  const byId = new Map(out.map((m) => [m.id, m]));
  assert.deepEqual(byId.get(2).result.tools.map((t) => t.name).sort(), ["build_parking_lot_brief", "export_reminders_ics"]);
  assert.equal(byId.get(3).result.structuredContent.shareable, false);
  assert.equal(byId.get(3).result.structuredContent.brief, null);
  assert.equal(byId.get(4).result.structuredContent.shareable, false);
  assert.equal(byId.get(5).result.structuredContent.shareable, true);
  assert.match(byId.get(5).result.structuredContent.brief, /lisinopril/);
  assert.equal(byId.get(6).result.structuredContent.ics, null);
  assert.equal(byId.get(7).result.structuredContent.shareable, true);
  assert.match(byId.get(7).result.structuredContent.ics, /BEGIN:VCALENDAR/);
  assert.equal(byId.get(7).result.structuredContent.brief, null);
  assert.equal(byId.get(8).result.structuredContent.shareable, false);
  assert.ok(out.some((m) => m.error));
  assert.equal(byId.get(9).error.code, -32602);
});

test("MCP rejects duplicate keys and pollution keys in raw messages", () => {
  const raw = '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"build_parking_lot_brief","arguments":{"input":{"type":"transcript","data":[{"transcript":"ok."}]},"clinicianApproved":false,"clinicianApproved":true}}}';
  const out = mcp([raw, '{"jsonrpc":"2.0","id":2,"method":"ping","__proto__":{}}']);
  assert.ok(out[0].error);
  assert.ok(out[1].error);
});

test("demo is static and avoids unsafe DOM APIs", () => {
  const html = fs.readFileSync(path.join(ROOT, "demo", "index.html"), "utf8");
  for (const bad of ["innerHTML", "outerHTML", "insertAdjacentHTML", "eval(", "new Function", "fetch(", "XMLHttpRequest", "WebSocket", "http://", "https://", "document.write"]) {
    assert.ok(!html.includes(bad), "demo contains " + bad);
  }
  assert.match(html, /textContent/);
  assert.match(html, /createElement/);
});

test("tracked public files contain no dollar sign and no personal cell", () => {
  const files = [];
  const walk = (d) => {
    for (const n of fs.readdirSync(d)) {
      if ([".git", "_work", "proof", "node_modules", "tmp"].includes(n)) continue;
      const p = path.join(d, n);
      if (fs.statSync(p).isDirectory()) walk(p);
      else files.push(p);
    }
  };
  walk(ROOT);
  for (const f of files) {
    const s = fs.readFileSync(f, "utf8");
    assert.ok(!s.includes(String.fromCharCode(36)), "dollar in " + f);
    assert.ok(!s.includes("305" + "-680" + "-7304"), "cell in " + f);
  }
});

test("buildFromValue handles object input", () => {
  const r = buildFromValue({ ...streams(), ...APPROVAL });
  assert.equal(r.exit_code, 0);
  assert.equal(buildFromValue(null).exit_code, 2);
});

test("buildFromPath on fixtures", () => {
  assert.equal(buildFromPath("fixtures/streams-approved.json", {}, { rootDir: ROOT }).exit_code, 0);
});
