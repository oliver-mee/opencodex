import { buildExecArgv } from "./ssh-argv";
import type { SshRunner } from "./ssh-runner";
import type { LinkRecord } from "./store";
import { windowsChildHttpArgv } from "./remote-windows";
import { isRouteProofId, LINK_ROUTE_PROOF_HEADER } from "./route-proof";
import { MEMORY_DRAIN_RESTART_MS, REPLACEMENT_READY_TIMEOUT_MS } from "../lib/system-restart-contract";

export const LINK_COMMAND_WORK_MS = 15_000;
export const LINK_COMMAND_MAX_MS = 60_000;
export const LINK_RELAY_VERIFY_MS = 15_000;
export const LINK_CATALOG_MAX_BYTES = 4 * 1024 * 1024;

/** Probe latency pays for SSH setup without making the remote work window unbounded. */
export function linkCommandBudget(latencyMs = 0): number {
  const latency = Number.isFinite(latencyMs) ? Math.max(0, latencyMs) : 0;
  return Math.min(LINK_COMMAND_MAX_MS, LINK_COMMAND_WORK_MS + Math.ceil(latency * 4));
}

/** Post-restart relay check: the health and catalog probes are two SSH commands, so each pays SSH setup. */
export function linkRelayBudget(latencyMs = 0): number {
  const latency = Number.isFinite(latencyMs) ? Math.max(0, latencyMs) : 0;
  return Math.min(LINK_COMMAND_MAX_MS, LINK_RELAY_VERIFY_MS + 2 * Math.ceil(latency * 4));
}

export function linkRestartBudget(latencyMs = 0): number {
  return MEMORY_DRAIN_RESTART_MS + REPLACEMENT_READY_TIMEOUT_MS + linkCommandBudget(latencyMs);
}

/**
 * Credential-free Child HTTP probe. Ignore curlrc/proxies; never follow a redirect. A route
 * readiness proof (src/link/route-proof.ts) sends its id in one fixed header, catalog only.
 */
export function remoteChildHttpArgv(port: number, path: "healthz" | "v1/catalog", timeoutMs = LINK_RELAY_VERIFY_MS, platform: "posix" | "windows" = "posix", routeProofId?: string): string[] {
  if (routeProofId !== undefined && (path !== "v1/catalog" || !isRouteProofId(routeProofId))) throw new Error("invalid route proof");
  if (platform === "windows") return windowsChildHttpArgv(port, path, timeoutMs, routeProofId);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("invalid Child port");
  const seconds = Math.max(1, Math.ceil(Math.min(LINK_RELAY_VERIFY_MS, timeoutMs) / 1000));
  if (routeProofId !== undefined) {
    return ["sh", "-c", 'curl -q --noproxy "*" --silent --show-error --fail --connect-timeout 3 --max-time "$3" -H "' + LINK_ROUTE_PROOF_HEADER + ': $4" --write-out "\\n%{http_code}" "http://127.0.0.1:$1/$2"', "ocx-child-http", String(port), path, String(seconds), routeProofId];
  }
  return ["sh", "-c", 'curl -q --noproxy "*" --silent --show-error --fail --connect-timeout 3 --max-time "$3" --write-out "\\n%{http_code}" "http://127.0.0.1:$1/$2"', "ocx-child-http", String(port), path, String(seconds)];
}

export const REMOTE_CURL_PREFLIGHT = ["sh", "-c", 'command -v curl >/dev/null 2>&1 && curl -q --version >/dev/null 2>&1', "ocx-curl-preflight"];

export function parseChildHttp(stdout: string): unknown {
  const match = /\n200$/.exec(stdout.trimEnd());
  if (!match) throw new Error("Child HTTP probe did not return 200");
  return JSON.parse(stdout.trimEnd().slice(0, match.index));
}

export function isChildHealth(value: unknown, role: "standalone" | "client", expectedPort: number): boolean {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const body = value as Record<string, unknown>;
  return body.port === expectedPort && body.service === "opencodex" && Number.isInteger(body.pid) && (body.pid as number) > 0
    && (role === "client" ? body.role === "client" : (body.role === undefined || body.role === "standalone") && body.restartCapability === "v1");
}

/** An HTTP response from the Child's reverse port, even 401, proves transport only. A remote
 * curl timeout with no HTTP status is distinct from an SSH failure or a missing remote curl. */
export async function probeReverseForward(runner: SshRunner, record: LinkRecord, knownHostsFile: string, signal: AbortSignal): Promise<"responded" | "stalled" | "unknown"> {
  try {
    const result = await runner.run(buildExecArgv({
      alias: record.alias, knownHostsFile, route: record.explicitRoute ?? null,
      argv: ["sh", "-c", 'exec curl -q --noproxy "*" --silent --connect-timeout 3 --max-time 5 --output /dev/null --write-out "%{http_code}" "$1"',
        "ocx-forward-probe", `http://127.0.0.1:${record.tunnelPort}/readyz`],
    }), { signal, timeoutMs: 20_000, maxOutputBytes: 1024 });
    if (result.code === 0 && /^[1-5]\d\d$/.test(result.stdout)) return "responded";
    if (result.code === 28 && result.stdout === "000") return "stalled";
  } catch { /* No verdict without a bounded remote HTTP result. */ }
  return "unknown";
}

const HOME_SAMPLE_INTERVAL_MS = 1_000;
const HOME_SAMPLE_GRACE_MS = 250;

/** A local reply before SSH setup cannot vouch for the Home during the remote HTTP check. */
export async function confirmReverseForward(runner: SshRunner, record: LinkRecord, knownHostsFile: string, homePort: number, signal: AbortSignal): Promise<"responded" | "stalled" | "unknown"> {
  const monitor = new AbortController();
  const proofSignal = AbortSignal.any([signal, monitor.signal]);
  const homeResponds = async (): Promise<boolean> => {
    try {
      const response = await fetch(`http://127.0.0.1:${homePort}/readyz`, {
        redirect: "error", keepalive: false, signal: AbortSignal.any([proofSignal, AbortSignal.timeout(2_000)]),
      });
      void response.body?.cancel().catch(() => {});
      return response.status === 401;
    } catch { return false; }
  };
  if (!await homeResponds() || proofSignal.aborted) return "unknown";

  let pending: Promise<void> | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let sampleDue = performance.now();
  // Keep deadlines anchored to the start of confirmation. A late callback cannot make up for a missed sample.
  const hasCoverage = () => !proofSignal.aborted && performance.now() <= sampleDue + HOME_SAMPLE_GRACE_MS;
  const sampleHome = (): void => {
    if (!hasCoverage() || pending) {
      monitor.abort();
      return;
    }
    sampleDue += HOME_SAMPLE_INTERVAL_MS;
    pending = homeResponds().then(healthy => {
      if (!healthy || !hasCoverage()) monitor.abort();
    }).finally(() => { pending = undefined; });
    timer = setTimeout(sampleHome, Math.max(0, sampleDue - performance.now()));
  };
  const remote = probeReverseForward(runner, record, knownHostsFile, proofSignal);
  sampleHome();
  try {
    const confirmation = await remote;
    if (confirmation !== "stalled") return confirmation;
    // The remote process may have timed out while this event loop was unable to run the timer.
    if (!hasCoverage()) return "unknown";
    clearTimeout(timer);
    await pending;
    return hasCoverage() && await homeResponds() && hasCoverage() ? "stalled" : "unknown";
  } finally {
    clearTimeout(timer);
    monitor.abort();
  }
}
