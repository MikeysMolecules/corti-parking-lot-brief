# corti-parking-lot-brief

The Parking Lot Brief turns a Corti visit transcript, a Corti facts list, or a Corti FHIR Extraction R4 Bundle into three things a patient can use in the parking lot after a visit:

1. A 60 second plain English brief: what changed, medicines and schedule, follow up steps, and the exact warning symptoms that mean call back.
2. A voice summary script of about 60 seconds or less.
3. An RFC 5545 calendar reminder file for medicine times and follow up.

It runs offline. It never calls Corti, never stores visit data, and never changes a clinical record. Output follows the Corti zero retention default, reported as the header X-Corti-Retention-Policy: none.

## Safety gates

Shareable output is locked until a clinician signs off. Locked means exit code 2, shareable false, and the brief, voice script, and calendar export are withheld.

* Clinician sign off needs clinicianApproved to be the boolean true, a non empty clinicianId, and a valid approvedAt timestamp with a timezone. The text "true", the number 1, or any other truthy value does not unlock anything.
* Sharing with a caregiver (audience "caregiver") also needs caregiverConsent to be the boolean true.
* Identifiers are redacted by default: Social Security numbers, medical record numbers, dates of birth, phone numbers, email addresses, street addresses, patient names and identifiers from a FHIR Patient resource, and secret shaped values.

Sign off can be inside the input document, or in an envelope:

    {
      "visit": { "type": "transcript", "data": [{ "transcript": "Follow up in two weeks.", "delimiterBefore": "" }] },
      "clinicianApproved": true,
      "clinicianId": "dr-demo-01",
      "approvedAt": "2026-12-26T16:00:00-05:00",
      "visitDate": "2026-12-26"
    }

Or it can be passed as command options.

## Supported input shapes

* Corti Streams transcript message: { "type": "transcript", "data": [ segments ] }, where a segment has transcript, delimiterBefore, time, final, speakerId, and participant.
* Corti Guided Documents transcript context: { "type": "transcript", "transcript": { "metadata": { "participantsRoles": [...] }, "transcripts": [ { "channel", "text", "start", "end" } ] } }.
* A saved transcript with a transcripts array. A status other than completed is blocked.
* Corti facts: { "type": "facts", "fact": [ ... ] } or { "facts": [ ... ] }. Facts with isDiscarded true are left out.
* A Guided Documents context array with text, transcript, and facts items.
* A FHIR R4 Bundle, or a FHIR Extraction response { "bundle": ..., "usageInfo": ... }. Conditions marked refuted are shown as ruled out.
* JSONL files, one document per line, and directories of JSON or JSONL files.

## CLI

    node bin/corti-parking-lot-brief.mjs fixtures/streams-approved.json
    node bin/corti-parking-lot-brief.mjs fixtures/facts.json --clinician-approved --clinician-id dr-demo-01 --approved-at 2026-12-26T16:00:00Z --json
    node bin/corti-parking-lot-brief.mjs fixtures/streams-approved.json --ics reminders.ics
    node bin/corti-parking-lot-brief.mjs fixtures/streams-approved.json --audience caregiver --caregiver-consent

Options: --json, --clinician-approved, --clinician-id, --approved-at, --audience patient|caregiver, --caregiver-consent, --ics FILE, --out-dir DIR.

Exit codes: 0 unlocked, 2 locked or blocked, 1 usage or IO error.

Exports are written only when unlocked, only to new files inside the working directory, and never overwrite an existing file.

## Local stdio MCP server

    node bin/corti-parking-lot-brief-mcp.mjs

JSON-RPC 2.0 over stdio, newline delimited or Content-Length framed. Tools:

* build_parking_lot_brief
* export_reminders_ics

Both tools take input (a document or JSON text) or path, plus clinicianApproved, clinicianId, approvedAt, audience, and caregiverConsent. The same gates apply.

## Demo

Open demo/index.html in a browser. It is one static file with no network calls, no external fonts, and no external scripts. Toggle clinician approval, caregiver consent, and audience to see locked and unlocked states on synthetic fixtures.

## Input hardening

* 2 MB cap for one file, 512 KB cap for each file in a directory scan, 200 file cap, 64 level JSON nesting cap, 20000 character string cap.
* Symlinks, hardlinks, FIFOs, devices, unreadable files, path traversal, and paths outside the working directory are rejected.
* Directory scans reject files that are not JSON or JSONL.
* JSON null, empty documents, malformed JSON, duplicate keys, wrong typed fields, and prototype pollution keys are rejected.
* A document cannot be both an envelope and a visit record, and cannot mix content containers.
* Impossible calendar dates such as 2026-02-30 are rejected.
* Control characters, DEL, and bidi characters in strings are rejected. Calendar text is escaped so it cannot inject new calendar properties.

## Test

    npm test

## License

MIT
