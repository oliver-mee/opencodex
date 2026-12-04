// Compare the message received by the fixture Home with stock OCX's report builder.
import assert from "node:assert/strict";
import { join } from "node:path";
import { readHomeRouteIntentRecord, readHomeCodexSettingsRecord } from "../../../src/client/link-home";
import { linkChildParityReport } from "../../../src/client/link-parity-reporter";
import { parseLinkChildParityReport } from "../../../src/link/child-parity";
import type { OcxClientConnectionConfig } from "../../../src/types";
const [home, raw] = process.argv.slice(2);
const wire = JSON.parse(raw!);
const parsed = parseLinkChildParityReport(wire);
assert(parsed);
const linkId = parsed.linkId;
const settings = readHomeCodexSettingsRecord(linkId, join(home!, "link/home-codex-settings.json"));
const routes = readHomeRouteIntentRecord(linkId, join(home!, "link/home-route-intent.json"));
assert(settings && routes);
const expected = linkChildParityReport({link: {linkId}} as OcxClientConnectionConfig,
  new Date(parsed.runtimeStartedAt).toISOString(), settings, parsed.sequence, routes);
assert.deepEqual(wire, expected);
