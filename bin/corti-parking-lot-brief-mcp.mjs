#!/usr/bin/env node
import { buildFromText, buildFromValue, buildFromPath, VERSION } from "../src/brief.mjs";
import { parseJsonStrict, clean, MAX_FILE_BYTES } from "../src/security.mjs";

const TOOLS = [
  {
    name: "build_parking_lot_brief",
    description: "Build a plain English patient brief, voice summary script, and reminder preview from a Corti visit transcript, facts list, or FHIR R4 Bundle. Output stays locked unless clinicianApproved is boolean true with clinicianId and approvedAt. Caregiver audience requires caregiverConsent true.",
    inputSchema: {
      type: "object",
      properties: {
        input: { description: "Visit document as a JSON object, or JSON text" },
        path: { type: "string", description: "Local JSON or JSONL file or directory inside the working directory" },
        clinicianApproved: { type: "boolean" },
        clinicianId: { type: "string" },
        approvedAt: { type: "string" },
        audience: { type: "string", enum: ["patient", "caregiver"] },
        caregiverConsent: { type: "boolean" },
      },
    },
  },
  {
    name: "export_reminders_ics",
    description: "Export RFC 5545 reminders for medicine schedule and follow up. Withheld unless the same clinician sign off and consent gates pass.",
    inputSchema: {
      type: "object",
      properties: {
        input: { description: "Visit document as a JSON object, or JSON text" },
        path: { type: "string" },
        clinicianApproved: { type: "boolean" },
        clinicianId: { type: "string" },
        approvedAt: { type: "string" },
        audience: { type: "string", enum: ["patient", "caregiver"] },
        caregiverConsent: { type: "boolean" },
      },
    },
  },
];

function reply(id, result) {
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id, result }) + "\n");
}

function replyError(id, code, message) {
  process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: id ?? null, error: { code, message: clean(message) } }) + "\n");
}

function isObj(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function runTool(name, args) {
  const wantIcs = name === "export_reminders_ics";
  const options = Object.create(null);
  for (const k of ["clinicianApproved", "clinicianId", "approvedAt", "audience", "caregiverConsent"]) {
    if (Object.prototype.hasOwnProperty.call(args, k)) options[k] = args[k];
  }
  for (const k of Object.keys(args)) {
    if (!["input", "path", "clinicianApproved", "clinicianId", "approvedAt", "audience", "caregiverConsent"].includes(k)) {
      return { tool: "corti-parking-lot-brief", status: "BLOCKED", exit_code: 2, shareable: false, locked: true, reasons: [{ code: "PLB004", message: "unknown tool argument" }], brief: null, voiceScript: null, ics: null };
    }
  }
  const hasInput = Object.prototype.hasOwnProperty.call(args, "input");
  const hasPath = Object.prototype.hasOwnProperty.call(args, "path");
  if (hasInput === hasPath) {
    return { tool: "corti-parking-lot-brief", status: "BLOCKED", exit_code: 2, shareable: false, locked: true, reasons: [{ code: "PLB005", message: "give exactly one of input or path" }], brief: null, voiceScript: null, ics: null };
  }
  let result;
  if (hasPath) {
    if (typeof args.path !== "string") {
      return { tool: "corti-parking-lot-brief", status: "ERROR", exit_code: 1, shareable: false, locked: true, reasons: [{ code: "PLB020", message: "path must be a string" }], brief: null, voiceScript: null, ics: null };
    }
    result = buildFromPath(args.path, options, { wantIcs });
  } else if (typeof args.input === "string") {
    result = buildFromText(args.input, options, { wantIcs });
  } else {
    result = buildFromValue(args.input, options, { wantIcs });
  }
  if (wantIcs && Array.isArray(result.results)) {
    for (const r of result.results) { r.brief = null; r.voiceScript = null; delete r.sections; }
  } else if (wantIcs) {
    result.brief = null;
    result.voiceScript = null;
    delete result.sections;
  }
  return result;
}

function handle(msg) {
  if (!isObj(msg)) {
    replyError(null, -32600, "invalid request");
    return;
  }
  const id = Object.prototype.hasOwnProperty.call(msg, "id") ? msg.id : undefined;
  const isNotification = id === undefined;
  if (msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
    if (!isNotification) replyError(typeof id === "string" || typeof id === "number" ? id : null, -32600, "invalid request");
    return;
  }
  if (id !== undefined && typeof id !== "string" && typeof id !== "number") {
    replyError(null, -32600, "invalid request id");
    return;
  }
  if (msg.method === "initialize") {
    if (!isNotification) reply(id, { protocolVersion: "2024-11-05", capabilities: { tools: {} }, serverInfo: { name: "corti-parking-lot-brief", version: VERSION } });
    return;
  }
  if (msg.method === "notifications/initialized" || msg.method.startsWith("notifications/")) return;
  if (msg.method === "ping") {
    if (!isNotification) reply(id, {});
    return;
  }
  if (msg.method === "tools/list") {
    if (!isNotification) reply(id, { tools: TOOLS });
    return;
  }
  if (msg.method === "tools/call") {
    if (isNotification) return;
    const params = msg.params;
    if (!isObj(params) || typeof params.name !== "string") {
      replyError(id, -32602, "invalid params");
      return;
    }
    if (!TOOLS.some((t) => t.name === params.name)) {
      replyError(id, -32602, "unknown tool");
      return;
    }
    let args = {};
    if (Object.prototype.hasOwnProperty.call(params, "arguments")) {
      if (!isObj(params.arguments)) {
        replyError(id, -32602, "arguments must be an object");
        return;
      }
      args = params.arguments;
    }
    let result;
    try {
      result = runTool(params.name, args);
    } catch {
      result = { status: "ERROR", exit_code: 1, shareable: false, locked: true, reasons: [{ code: "PLB001", message: "tool failed" }] };
    }
    reply(id, {
      content: [{ type: "text", text: JSON.stringify(result) }],
      structuredContent: result,
      isError: result.exit_code !== 0,
    });
    return;
  }
  if (!isNotification) replyError(id, -32601, "method not found");
}

let buffer = Buffer.alloc(0);

function processBuffer() {
  while (true) {
    // Content-Length framing
    const head = buffer.subarray(0, 16).toString("latin1");
    if (/^content-length:/i.test(head)) {
      const sep = buffer.indexOf("\r\n\r\n");
      if (sep === -1) {
        if (buffer.length > 8192) { replyError(null, -32700, "header too large"); buffer = Buffer.alloc(0); }
        return;
      }
      const header = buffer.subarray(0, sep).toString("latin1");
      const m = /content-length:\s*(\d{1,9})/i.exec(header);
      if (!m) { replyError(null, -32700, "bad header"); buffer = buffer.subarray(sep + 4); continue; }
      const len = Number(m[1]);
      if (len > MAX_FILE_BYTES) { replyError(null, -32700, "message too large"); buffer = Buffer.alloc(0); return; }
      if (buffer.length < sep + 4 + len) return;
      const body = buffer.subarray(sep + 4, sep + 4 + len).toString("utf8");
      buffer = buffer.subarray(sep + 4 + len);
      dispatch(body);
      continue;
    }
    const nl = buffer.indexOf(10);
    if (nl === -1) {
      if (buffer.length > MAX_FILE_BYTES) { replyError(null, -32700, "message too large"); buffer = Buffer.alloc(0); }
      return;
    }
    const line = buffer.subarray(0, nl).toString("utf8").replace(/\r(?![\s\S])/, "");
    buffer = buffer.subarray(nl + 1);
    if (line.trim() === "") continue;
    dispatch(line);
  }
}

function dispatch(text) {
  const parsed = parseJsonStrict(text);
  if (!parsed.ok) {
    replyError(null, parsed.code === "PLB001" ? -32700 : -32600, parsed.message);
    return;
  }
  if (Array.isArray(parsed.value)) {
    if (parsed.value.length === 0) { replyError(null, -32600, "empty batch"); return; }
    for (const m of parsed.value) handle(m);
    return;
  }
  handle(parsed.value);
}

process.stdin.on("data", (chunk) => {
  buffer = Buffer.concat([buffer, chunk]);
  processBuffer();
});
process.stdin.on("end", () => {
  if (buffer.length && buffer.toString("utf8").trim() !== "") dispatch(buffer.toString("utf8"));
  process.exitCode = 0;
});
process.stdout.on("error", () => { process.exitCode = 1; });
