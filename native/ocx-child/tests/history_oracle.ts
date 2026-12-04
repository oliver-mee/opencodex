// Cross-check the public Rust CLI against the stock GET handler with an isolated store.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { handleIntegrationRoutes } from "../../../src/server/management/integration-routes";
import type { ManagementContext } from "../../../src/server/management/context";

const home = process.env.OPENCODEX_HOME!;
const config = JSON.parse(readFileSync(join(home, "config.json"), "utf8"));
for (const [path, output] of Object.entries(JSON.parse(readFileSync(join(home, "checked-history.json"), "utf8")))) {
  const url = new URL(path, "http://localhost");
  const response = await handleIntegrationRoutes({req: new Request(url), url, config, deps: {}} as ManagementContext);
  assert.equal(response?.status, 200, String(url));
  assert.deepEqual(output, await response!.json(), String(url));
}
