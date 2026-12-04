import { spawnSync } from "node:child_process";
import { isAbsolute } from "node:path";
import { directLocalHttpFetch } from "../server/direct-local-http";

export const NATIVE_CHILD_PLACEHOLDER_KEY = "opencodex-local";

/** The opt-in path is the trusted native executable, never a PID or URL supplied by healthz. */
export async function nativeChildLaunchPort(): Promise<number | undefined> {
  const binary = process.env.OCX_CHILD_BINARY;
  if (binary === undefined) return undefined;
  if (process.platform === "win32") throw new Error("The Rust child launcher requires a POSIX system.");
  if (!isAbsolute(binary)) throw new Error("OCX_CHILD_BINARY must name an absolute path to ocx-child.");
  const result = spawnSync(binary, ["status", "--json"], {
    encoding: "utf8",
    timeout: 4_000,
    maxBuffer: 64 * 1024,
  });
  if (result.status !== 0) throw new Error("Could not read the Rust child's status.");
  const status = JSON.parse(result.stdout);
  const port = status?.listen?.port;
  if (status?.ephemeralChild !== true || status.runtimeRole !== "client"
    || status.proxy?.running !== true || status.listen?.hostname !== "127.0.0.1"
    || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("The Rust child must be attached and running for this OpenCodex home.");
  }
  const ready = await directLocalHttpFetch(`http://127.0.0.1:${port}/readyz`, {
    redirect: "error",
    signal: AbortSignal.timeout(4_000),
  });
  await ready.body?.cancel();
  if (!ready.ok) throw new Error("The Rust child's Remote Link is not ready.");
  return port;
}

/** Replace Bun in place so the launcher leaves no second resident process. */
export function execNativeChildApp(command: string, args: string[], env: NodeJS.ProcessEnv): number {
  const executable = Bun.which(command, { PATH: env.PATH });
  if (!executable) {
    console.error(`❌ \`${command}\` CLI not found on PATH.`);
    return 1;
  }
  if (!process.execve) {
    console.error("The Rust child launcher requires process.execve support.");
    return 1;
  }
  try {
    process.execve(executable, [executable, ...args], env);
    return 1;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    console.error(`❌ Failed to launch ${command}: ${message}`);
    return 1;
  }
}
