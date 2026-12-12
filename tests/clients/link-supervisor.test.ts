import { expect, test } from "bun:test";
import { createLinkSupervisor } from "../../src/link/supervisor";
import { createSshRunner, type SshChild, type SshRunner } from "../../src/link/ssh-runner";
import type { LinkStore } from "../../src/link/store";

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(next => { resolve = next; });
  return { promise, resolve };
}

function record(direction: "hub-initiated" | "client-initiated", id: string) {
  return {
    id,
    alias: `${id}.example`,
    direction,
    hostKeyFingerprint: direction === "client-initiated" ? null : "SHA256:abcdefghijklmnop",
    tunnelPort: 19002,
    apiKeyId: `${id}-key`,
    createdAt: "2026-09-25T00:00:00.000Z",
  } as const;
}

function fakeRunner() {
  const children: Array<{ child: SshChild; resolve: (code: number) => void; stderr: string }> = [];
  const runner: SshRunner = {
    async run() { return { code: 0, stdout: "", stderr: "" }; },
    spawnTunnel(argv) {
      const exit = deferred<number>();
      const item = { stderr: "", resolve: exit.resolve, child: undefined as unknown as SshChild };
      item.child = {
        pid: 400 + children.length,
        argv: [...argv],
        exited: exit.promise,
        stderr: Promise.resolve().then(() => item.stderr),
        kill: () => exit.resolve(143),
      };
      children.push(item);
      return item.child;
    },
  };
  return { runner, children };
}

function baseStore(...links: LinkStore["links"]): LinkStore {
  return { version: 1, listenerPort: 19001, links };
}

function heldForwardFixture(replacementExitsImmediately = true) {
  const fake = fakeRunner();
  const listen = (port: number) => Bun.listen({ hostname: "127.0.0.1", port, socket: { data() {} } });
  // Model sshd's listener separately from the old Home ssh process. Its port stays bound even after that process exits.
  const oldForward = listen(0);
  const link = { ...record("hub-initiated", "lnk_0123456789abcdef"), tunnelPort: oldForward.port };
  const oldExit = deferred<void>();
  const teardown = deferred<void>();
  const live = new Set<SshChild>();
  const signals: Array<[number, string]> = [];
  let current = 0;
  let tick = () => {};
  const supervisor = createLinkSupervisor({
    readStore: () => baseStore(link),
    runner: { ...fake.runner, spawnTunnel(argv) {
      const child = fake.runner.spawnTunnel(argv);
      const item = fake.children.at(-1)!;
      const index = fake.children.length - 1;
      expect(live.size).toBe(0);
      live.add(child);
      void child.exited.then(() => live.delete(child));
      Object.defineProperty(child, "stderr", { value: child.exited.then(() => item.stderr) });
      child.kill = signal => {
        signals.push([index, signal ?? "SIGTERM"]);
        if (index === 0) {
          teardown.resolve();
          void oldExit.promise.then(() => item.resolve(143));
        } else item.resolve(143);
      };
      if (index > 0 && (index !== 1 || replacementExitsImmediately)) {
        try {
          const replacementForward = listen(link.tunnelPort);
          void child.exited.then(() => replacementForward.stop(true));
        } catch (error) {
          expect((error as NodeJS.ErrnoException).code).toBe("EADDRINUSE");
          item.stderr = `Error: remote port forwarding failed for listen port ${link.tunnelPort}`;
          item.resolve(255);
        }
      }
      return child;
    } },
    now: () => current,
    setTimer: callback => { tick = callback; return 1 as unknown as ReturnType<typeof setInterval>; },
    clearTimer: () => {},
    readPidfile: () => null, writePidfile: () => {}, removePidfile: () => {},
    killProcess: () => { throw new Error("cannot signal an unowned process"); },
    sshCapture: () => null,
  });
  async function advance(ms: number) {
    current += ms;
    tick();
    for (let turn = 0; turn < 12; turn++) await Promise.resolve();
  }
  supervisor.start();
  supervisor.notifyAuthenticatedRequest?.(link.apiKeyId);
  return {
    ...fake, link, supervisor, signals, advance,
    releaseForward: () => oldForward.stop(true),
    async reconnect() {
      const restarting = supervisor.reconnect(link.id);
      await teardown.promise;
      try { expect(fake.children).toHaveLength(1); } finally { oldExit.resolve(); }
      expect(await restarting).toBe(true);
      await advance(0);
    },
  };
}

test("#8753 waits for the owned ssh exit, then retries its held remote forward on the same port", async () => {
  const h = heldForwardFixture();
  try {
    await h.reconnect();
    expect(h.children).toHaveLength(2);
    expect(h.supervisor.status()[0]).toMatchObject({
      pid: null, state: { kind: "failed", reason: "forward", detail: "remote_forward_conflict", retryAt: 1_000 },
    });
    await h.advance(999);
    expect(h.children).toHaveLength(2);
    h.releaseForward();
    await h.advance(1);
    expect(h.children).toHaveLength(3);
    expect(h.children[2]!.child.argv).toEqual(h.children[0]!.child.argv);
    expect(h.signals).toEqual([[0, "SIGTERM"]]);
    h.supervisor.notifyAuthenticatedRequest?.(h.link.apiKeyId);
    expect(h.supervisor.status()[0]?.state.kind).toBe("connected");
  } finally { h.releaseForward(); await h.supervisor.stop(); }
});

test("#8753 still retries a refusal after the replacement outlived the SSH liveness grace", async () => {
  const h = heldForwardFixture(false);
  try {
    await h.reconnect();
    await h.advance(5_000);
    expect(h.supervisor.status()[0]?.state.kind).toBe("connected");
    h.children[1]!.stderr = `Error: remote port forwarding failed for listen port ${h.link.tunnelPort}`;
    h.children[1]!.resolve(255);
    await h.advance(0);
    expect(h.supervisor.status()[0]?.state).toMatchObject({ detail: "remote_forward_conflict", retryAt: 6_000 });
    h.releaseForward();
    await h.advance(1_000);
    expect(h.children).toHaveLength(3);
  } finally { h.releaseForward(); await h.supervisor.stop(); }
});

test.each(["exhausted", "late tick", "disconnect", "reconnect", "shutdown"] as const)(
  "#8753 bounds the old forward retry or cancels it on %s", async action => {
    const h = heldForwardFixture();
    try {
      await h.reconnect();
      expect(h.supervisor.status()[0]?.state).toMatchObject({ retryAt: 1_000 });
      if (action === "exhausted") {
        await h.advance(1_000);
        expect(h.children).toHaveLength(3);
        expect(h.supervisor.status()[0]?.state).toMatchObject({ retryAt: 3_000 });
        await h.advance(2_000);
        expect(h.children).toHaveLength(4);
        expect(h.supervisor.status()[0]?.state).toMatchObject({
          kind: "failed", reason: "forward", detail: "remote_forward_conflict", retryAt: 63_000, inFlight: false,
        });
        await h.advance(9_000);
        expect(h.children).toHaveLength(4);
      } else if (action === "late tick") {
        await h.advance(9_000);
        expect(h.children).toHaveLength(2);
        expect(h.supervisor.status()[0]?.state).toMatchObject({ retryAt: 60_000 });
      } else {
        if (action === "disconnect") await h.supervisor.stopLink(h.link.id);
        else if (action === "shutdown") await h.supervisor.stop();
        else {
          expect(await h.supervisor.reconnect(h.link.id)).toBe(true);
          await h.advance(0);
          expect(h.supervisor.status()[0]?.state).toMatchObject({ retryAt: 60_000 });
        }
        h.releaseForward();
        await h.advance(3_000);
        expect(h.children).toHaveLength(action === "reconnect" ? 3 : 2);
      }
      expect(h.signals).toEqual([[0, "SIGTERM"]]);
    } finally { h.releaseForward(); await h.supervisor.stop(); }
  },
);

test.each([
  ["Host key verification failed.", "hostkey"],
  ["Permission denied (publickey).", "auth"],
  ["Connection refused", "network"],
] as const)("an inherited stderr pipe does not stall the supervisor after %s", async (diagnostic, reason) => {
  const children: Array<{ exit: (code: number) => void; stderr: ReadableStream<Uint8Array> }> = [];
  let cancelled = 0;
  const spawn = (() => {
    const exit = deferred<number>();
    const stderr = new ReadableStream<Uint8Array>({
      start(controller) { controller.enqueue(new TextEncoder().encode(diagnostic)); },
      cancel() { cancelled += 1; },
    });
    const child = { pid: 400 + children.length, stdout: new ReadableStream<Uint8Array>({ start(c) { c.close(); } }),
      stderr, exited: exit.promise, kill() { exit.resolve(143); } };
    children.push({ exit: exit.resolve, stderr });
    return child;
  }) as unknown as typeof Bun.spawn;
  let current = 0;
  let tick!: () => void;
  const supervisor = createLinkSupervisor({
    readStore: () => baseStore(record("hub-initiated", "lnk_0123456789abcdef")),
    runner: createSshRunner({ spawn }), now: () => current, random: () => 0.5,
    readPidfile: () => null, writePidfile: () => {}, removePidfile: () => {},
    setTimer: callback => { tick = callback; return 1 as unknown as ReturnType<typeof setInterval>; }, clearTimer: () => {},
  });
  supervisor.start();
  try {
    children[0]!.exit(255);
    await Bun.sleep(500);
    expect(cancelled).toBe(1);
    expect(children[0]!.stderr.locked).toBe(false);
    if (reason === "network") {
      expect(supervisor.status()[0]!.state).toMatchObject({ kind: "reconnecting", retryAt: 1_000 });
      current = 300_000;
      tick();
      expect(supervisor.status()[0]!.state).toEqual({ kind: "failed", since: 300_000, reason: "timeout", retryAt: 360_000, inFlight: false });
      current = 360_000;
    } else {
      expect(supervisor.status()[0]!.state).toMatchObject({ kind: "failed", reason });
      current = 1_000;
      tick();
      expect(children).toHaveLength(1); // Never use the transient retry cadence for these diagnostics.
      current = 300_000;
    }
    tick();
    expect(children).toHaveLength(reason === "hostkey" ? 1 : 2);
  } finally {
    await supervisor.stop();
  }
});

test.each(["remove", "reload", "R1 reload removal", "R1b client-owned reload", "R2 stop", "store removal", "store record change", "store listener change"] as const)("reconnect with deferred exit cannot outrun %s", async action => {
  const fake = fakeRunner();
  const link = record("hub-initiated", "lnk_0123456789abcdef");
  let store = baseStore(link);
  const live = new Set<SshChild>();
  const supervisor = createLinkSupervisor({
    readStore: () => store,
    runner: { ...fake.runner, spawnTunnel(argv) {
      const child = fake.runner.spawnTunnel(argv);
      live.add(child);
      void child.exited.then(() => live.delete(child));
      return child;
    } },
    readPidfile: () => null, writePidfile: () => {}, removePidfile: () => {},
    setTimer: () => 1 as unknown as ReturnType<typeof setInterval>, clearTimer: () => {},
  });
  supervisor.start();
  fake.children[0]!.child.kill = () => {};
  const reconnect = supervisor.reconnect(link.id);
  // Let reconnect reach the deferred exit, even if lifecycle work is queued.
  for (let turn = 0; turn < 4; turn += 1) await Promise.resolve();
  let mutation: Promise<void>;
  let settled = false;
  if (action === "remove") {
    mutation = supervisor.stopLink(link.id);
    store = baseStore();
  } else if (action === "reload") {
    store = { ...baseStore({ ...link, alias: "new-child", tunnelPort: 19003 }), listenerPort: 19004 };
    mutation = supervisor.reload();
  } else if (action === "R1 reload removal" || action === "R1b client-owned reload") {
    store = action === "R1 reload removal" ? baseStore()
      : baseStore({ ...link, direction: "client-initiated", hostKeyFingerprint: null });
    mutation = supervisor.reload();
  } else if (action === "R2 stop") mutation = supervisor.stop();
  else {
    store = action === "store removal" ? baseStore()
      : action === "store record change" ? baseStore({ ...link, alias: "new-child", tunnelPort: 19003 })
      : { ...baseStore(link), listenerPort: 19004 };
    mutation = reconnect.then(() => {});
  }
  void mutation.then(() => { settled = true; });
  for (let turn = 0; turn < 4; turn += 1) await Promise.resolve();
  const settledBeforeExit = settled;
  const spawnedBeforeExit = fake.children.length;
  const liveBeforeExit = live.size;
  fake.children[0]!.resolve(143);
  try {
    expect(await reconnect).toBe(false);
    await mutation;
    expect(settledBeforeExit).toBe(false);
    expect(spawnedBeforeExit).toBe(1);
    expect(liveBeforeExit).toBe(1);
    expect(live.size).toBe(action === "reload" ? 1 : 0);
    expect(fake.children).toHaveLength(action === "reload" ? 2 : 1);
    if (action === "reload") {
      expect(fake.children[1]!.child.argv).toContain("new-child");
      expect(fake.children[1]!.child.argv).toContain("127.0.0.1:19003:127.0.0.1:19004");
      expect(supervisor.status()[0]!.pid).toBe(fake.children[1]!.child.pid);
    }
    if (action === "R1 reload removal") expect(supervisor.status()).toEqual([]);
    if (action === "R1b client-owned reload") expect(supervisor.status()).toEqual([
      { linkId: link.id, direction: "client-initiated", state: "client-owned", pid: null },
    ]);
  } finally { await mutation; await supervisor.stop(); }
});

test("reconnect queued behind a draining reload uses its updated tunnel port", async () => {
  const fake = fakeRunner();
  const link = record("hub-initiated", "lnk_0123456789abcdef");
  let store = baseStore(link);
  const supervisor = createLinkSupervisor({ readStore: () => store, runner: fake.runner,
    readPidfile: () => null, writePidfile: () => {}, removePidfile: () => {},
    setTimer: () => 1 as unknown as ReturnType<typeof setInterval>, clearTimer: () => {},
  });
  supervisor.start();
  fake.children[0]!.child.kill = () => {};
  store = baseStore({ ...link, tunnelPort: 19003 });
  const reloading = supervisor.reload();
  for (let turn = 0; turn < 4; turn += 1) await Promise.resolve();
  const restarting = supervisor.reconnect(link.id);
  expect(fake.children).toHaveLength(1);
  fake.children[0]!.resolve(143);
  try {
    await reloading;
    expect(await restarting).toBe(true);
    expect(fake.children).toHaveLength(3);
    expect(fake.children[2]!.child.argv).toContain("127.0.0.1:19003:127.0.0.1:19001");
    expect(supervisor.status()[0]!.pid).toBe(fake.children[2]!.child.pid);
    await expect(fake.children[1]!.child.exited).resolves.toBe(143);
  } finally { await reloading; await restarting; await supervisor.stop(); }
});

test("spawns only hub links with the exact reverse forward argv", () => {
  const fake = fakeRunner();
  const store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"));
  const supervisor = createLinkSupervisor({ readStore: () => store, runner: fake.runner, pidfileDir: "/tmp/opencodex-link-supervisor-test" });
  supervisor.start();
  expect(fake.children).toHaveLength(1);
  const argv = fake.children[0]!.child.argv;
  expect(argv).toContain("-R");
  expect(argv).toContain("127.0.0.1:19002:127.0.0.1:19001");
  expect(argv).toContain("ExitOnForwardFailure=yes");
  expect(supervisor.status()[0]!.state).toEqual({ kind: "connecting", since: expect.any(Number) });
  fake.children[0]!.resolve(143);
  return supervisor.stop();
});

test("reconnects transient network exits only after the injected timer is due", async () => {
  const fake = fakeRunner();
  const timers: Array<() => void> = [];
  let current = 0;
  const store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"));
  const supervisor = createLinkSupervisor({
    readStore: () => store,
    runner: fake.runner,
    pidfileDir: "/tmp/opencodex-link-supervisor-test",
    now: () => current,
    setTimer: callback => { timers.push(callback); return 1 as unknown as ReturnType<typeof setInterval>; },
    clearTimer: () => {},
    random: () => 0.5,
  });
  supervisor.start();
  fake.children[0]!.stderr = "connection refused";
  fake.children[0]!.resolve(1);
  await Promise.resolve();
  await Promise.resolve();
  expect(supervisor.status()[0]!.state).toMatchObject({ kind: "reconnecting", retryAt: 1000 });
  current = 999;
  timers[0]!();
  expect(fake.children).toHaveLength(1);
  current = 1000;
  timers[0]!();
  expect(fake.children).toHaveLength(2);
  await supervisor.stop();
});

test("marks a live tunnel connected after the grace period or authenticated catalog request", async () => {
  const fake = fakeRunner();
  const timers: Array<() => void> = [];
  let current = 0;
  const store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"));
  const supervisor = createLinkSupervisor({
    readStore: () => store,
    runner: fake.runner,
    pidfileDir: "/tmp/opencodex-link-supervisor-test",
    now: () => current,
    setTimer: callback => { timers.push(callback); return 1 as unknown as ReturnType<typeof setInterval>; },
    clearTimer: () => {},
  });
  supervisor.start();
  expect(supervisor.status()[0]!.state).toMatchObject({ kind: "connecting" });
  supervisor.notifyAuthenticatedRequest!("lnk_0123456789abcdef-key");
  expect(supervisor.status()[0]!.state).toMatchObject({ kind: "connected" });
  await supervisor.stop();

  const second = fakeRunner();
  const grace = createLinkSupervisor({
    readStore: () => store,
    runner: second.runner,
    pidfileDir: "/tmp/opencodex-link-supervisor-test",
    now: () => current,
    setTimer: callback => { timers.push(callback); return 2 as unknown as ReturnType<typeof setInterval>; },
    clearTimer: () => {},
  });
  current = 0;
  grace.start();
  current = 5_000;
  timers.at(-1)!();
  expect(grace.status()[0]!.state).toMatchObject({ kind: "connected" });
  second.children[0]!.resolve(143);
  await grace.stop();
});

test("auth failures retry every five minutes, a changed host key never does, and client links stay client-owned", async () => {
  const fake = fakeRunner();
  const timers: Array<() => void> = [];
  let current = 0;
  const store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"), record("client-initiated", "lnk_fedcba9876543210"));
  const supervisor = createLinkSupervisor({
    readStore: () => store,
    runner: fake.runner,
    pidfileDir: "/tmp/opencodex-link-supervisor-test",
    now: () => current,
    setTimer: callback => { timers.push(callback); return 1 as unknown as ReturnType<typeof setInterval>; },
    clearTimer: () => {},
  });
  supervisor.start();
  fake.children[0]!.stderr = "Permission denied";
  fake.children[0]!.resolve(1);
  await Promise.resolve();
  await Promise.resolve();
  expect(supervisor.status()[0]!.state).toEqual({ kind: "failed", since: 0, reason: "auth", retryAt: 300_000, inFlight: false });
  expect(supervisor.status()[1]).toMatchObject({ state: "client-owned", pid: null });
  current = 299_999;
  timers[0]!();
  expect(fake.children).toHaveLength(1);
  current = 300_000;
  timers[0]!();
  expect(fake.children).toHaveLength(2);
  fake.children[1]!.stderr = "Host key verification failed.";
  fake.children[1]!.resolve(255);
  await Promise.resolve();
  await Promise.resolve();
  const failed = supervisor.status()[0]!.state;
  expect(failed).toEqual({ kind: "failed", since: 0, reason: "hostkey", retries: 1 });
  for (let second = 0; second < 2 * 60 * 60; second += 10) {
    current += 10_000;
    timers[0]!();
  }
  expect(fake.children).toHaveLength(2);
  expect(supervisor.status()[0]!.state).toEqual(failed);
  await supervisor.stop();
});

test("the Home's -R supervisor retries a failed forward every minute (#8470) and promotes a retry that stays up", async () => {
  const fake = fakeRunner();
  const timers: Array<() => void> = [];
  let current = 0;
  const store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"));
  const supervisor = createLinkSupervisor({
    readStore: () => store,
    runner: fake.runner,
    pidfileDir: "/tmp/opencodex-link-supervisor-test",
    now: () => current,
    setTimer: callback => { timers.push(callback); return 1 as unknown as ReturnType<typeof setInterval>; },
    clearTimer: () => {},
    random: () => 0.5,
  });
  supervisor.start();
  current = 5_000;
  timers[0]!();
  expect(supervisor.status()[0]!.state).toEqual({ kind: "connected", since: 5_000 });
  // The Child's sshd still holds the forward of the session that just died.
  fake.children[0]!.stderr = "Error: remote port forwarding failed for listen port 19002";
  fake.children[0]!.resolve(255);
  await Promise.resolve();
  await Promise.resolve();
  expect(supervisor.status()[0]!.state).toEqual({
    kind: "failed", since: 5_000, reason: "forward", retryAt: 65_000, inFlight: false, detail: "remote_forward_conflict",
  });
  current = 64_999;
  timers[0]!();
  expect(fake.children).toHaveLength(1);
  current = 65_000;
  timers[0]!();
  expect(fake.children).toHaveLength(2);
  expect(supervisor.status()[0]!.state).toMatchObject({ kind: "failed", reason: "forward", inFlight: true });
  fake.children[1]!.stderr = "Error: remote port forwarding failed for listen port 19002";
  fake.children[1]!.resolve(255);
  await Promise.resolve();
  await Promise.resolve();
  expect(supervisor.status()[0]!.state).toEqual({
    kind: "failed", since: 5_000, reason: "forward", retryAt: 125_000, inFlight: false, retries: 1, detail: "remote_forward_conflict",
  });
  current = 124_999;
  timers[0]!();
  expect(fake.children).toHaveLength(2);
  current = 125_000;
  timers[0]!();
  expect(fake.children).toHaveLength(3);
  // A retry in flight is not killed for reading failed, and staying up past the retry grace proves it.
  current = 139_999;
  timers[0]!();
  expect(supervisor.status()[0]!.state).toMatchObject({ kind: "failed", inFlight: true });
  current = 140_000;
  timers[0]!();
  expect(supervisor.status()[0]!.state).toEqual({ kind: "connected", since: 140_000 });
  expect(supervisor.status()[0]!.pid).toBe(fake.children[2]!.child.pid);
  await supervisor.stop();
});

test("the Home's -R supervisor keeps a reconnected tunnel past the outage limit without a catalog request", async () => {
  const fake = fakeRunner();
  const timers: Array<() => void> = [];
  let current = 0;
  const store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"));
  const supervisor = createLinkSupervisor({
    readStore: () => store,
    runner: fake.runner,
    pidfileDir: "/tmp/opencodex-link-supervisor-test",
    now: () => current,
    setTimer: callback => { timers.push(callback); return 1 as unknown as ReturnType<typeof setInterval>; },
    clearTimer: () => {},
    random: () => 0.5,
  });
  supervisor.start();
  current = 5_000;
  timers[0]!();
  fake.children[0]!.stderr = "client_loop: send disconnect: Broken pipe";
  fake.children[0]!.resolve(255);
  await Promise.resolve();
  await Promise.resolve();
  expect(supervisor.status()[0]!.state).toMatchObject({ kind: "reconnecting", since: 5_000, retryAt: 6_000 });
  current = 6_000;
  timers[0]!();
  expect(fake.children).toHaveLength(2);
  // Still inside ssh's ConnectTimeout, a live retry proves nothing yet.
  current = 16_000;
  timers[0]!();
  expect(supervisor.status()[0]!.state).toMatchObject({ kind: "reconnecting", inFlight: true });
  current = 21_000;
  timers[0]!();
  expect(supervisor.status()[0]!.state).toEqual({ kind: "connected", since: 21_000 });
  // Past the five-minute outage limit, where the unpromoted retry used to be killed.
  for (; current < 400_000; current += 1_000) timers[0]!();
  expect(fake.children).toHaveLength(2);
  expect(supervisor.status()[0]!.state).toEqual({ kind: "connected", since: 21_000 });
  await supervisor.stop();
});

test("the Home's -R supervisor fails a long outage at five minutes, then retries it once a minute", async () => {
  const fake = fakeRunner();
  const timers: Array<() => void> = [];
  let current = 0;
  const store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"));
  const supervisor = createLinkSupervisor({
    readStore: () => store,
    runner: fake.runner,
    pidfileDir: "/tmp/opencodex-link-supervisor-test",
    now: () => current,
    setTimer: callback => { timers.push(callback); return 1 as unknown as ReturnType<typeof setInterval>; },
    clearTimer: () => {},
    random: () => 0.5,
  });
  supervisor.start();
  current = 5_000;
  timers[0]!();
  let exited = 0;
  // Every attempt hits a dead network until the link has been down for five minutes.
  while (current < 5_000 + 5 * 60_000) {
    for (; exited < fake.children.length; exited += 1) {
      fake.children[exited]!.stderr = "ssh: connect to host child.example port 22: Network is unreachable";
      fake.children[exited]!.resolve(255);
      await Promise.resolve();
      await Promise.resolve();
    }
    current += 1_000;
    timers[0]!();
  }
  expect(supervisor.status()[0]!.state).toEqual({ kind: "failed", since: 305_000, reason: "timeout", retryAt: 365_000, inFlight: false });
  const attempts = fake.children.length;
  current = 364_999;
  timers[0]!();
  expect(fake.children).toHaveLength(attempts);
  current = 365_000;
  timers[0]!();
  expect(fake.children).toHaveLength(attempts + 1);
  supervisor.notifyAuthenticatedRequest!("lnk_0123456789abcdef-key");
  expect(supervisor.status()[0]!.state).toEqual({ kind: "connected", since: 365_000 });
  await supervisor.stop();
});

test("the Home's -R supervisor lets a retry started just before the outage limit finish its grace", async () => {
  const fake = fakeRunner();
  const timers: Array<() => void> = [];
  let current = 0;
  const store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"));
  const supervisor = createLinkSupervisor({
    readStore: () => store,
    runner: fake.runner,
    pidfileDir: "/tmp/opencodex-link-supervisor-test",
    now: () => current,
    setTimer: callback => { timers.push(callback); return 1 as unknown as ReturnType<typeof setInterval>; },
    clearTimer: () => {},
    random: () => 0.5,
  });
  supervisor.start();
  current = 5_000;
  timers[0]!();
  fake.children[0]!.stderr = "client_loop: send disconnect: Broken pipe";
  fake.children[0]!.resolve(255);
  await Promise.resolve();
  await Promise.resolve();
  // The Home slept through the backoff; the first tick after waking starts the retry.
  current = 300_000;
  timers[0]!();
  expect(fake.children).toHaveLength(2);
  current = 305_000;
  timers[0]!();
  expect(supervisor.status()[0]).toMatchObject({
    state: { kind: "failed", reason: "timeout", inFlight: true },
    pid: fake.children[1]!.child.pid,
  });
  current = 315_000;
  timers[0]!();
  expect(supervisor.status()[0]!.state).toEqual({ kind: "connected", since: 315_000 });
  await supervisor.stop();
});

test("the Home's -R supervisor promotes a retry whose grace ends at the outage limit or before a late tick", async () => {
  const fake = fakeRunner();
  const timers: Array<() => void> = [];
  let current = 0;
  const store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"));
  const supervisor = createLinkSupervisor({
    readStore: () => store,
    runner: fake.runner,
    pidfileDir: "/tmp/opencodex-link-supervisor-test",
    now: () => current,
    setTimer: callback => { timers.push(callback); return 1 as unknown as ReturnType<typeof setInterval>; },
    clearTimer: () => {},
    random: () => 0.5,
  });
  supervisor.start();
  current = 5_000;
  timers[0]!();
  fake.children[0]!.stderr = "client_loop: send disconnect: Broken pipe";
  fake.children[0]!.resolve(255);
  await Promise.resolve();
  await Promise.resolve();
  // The retry's grace ends on the very tick that reaches the outage limit.
  current = 290_000;
  timers[0]!();
  current = 305_000;
  timers[0]!();
  expect(supervisor.status()[0]).toMatchObject({ state: { kind: "connected", since: 305_000 }, pid: fake.children[1]!.child.pid });
  fake.children[1]!.stderr = "client_loop: send disconnect: Broken pipe";
  fake.children[1]!.resolve(255);
  await Promise.resolve();
  await Promise.resolve();
  current = 600_000;
  timers[0]!();
  expect(fake.children).toHaveLength(3);
  // The Home sleeps past both deadlines; the retry that kept running is promoted on waking.
  current = 900_000;
  timers[0]!();
  expect(supervisor.status()[0]).toMatchObject({ state: { kind: "connected", since: 900_000 }, pid: fake.children[2]!.child.pid });
  await supervisor.stop();
});

test("a host-key exit still draining stderr at the outage limit stays terminal", async () => {
  const fake = fakeRunner();
  const timers: Array<() => void> = [];
  let current = 0;
  const store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"));
  const supervisor = createLinkSupervisor({
    readStore: () => store,
    runner: fake.runner,
    pidfileDir: "/tmp/opencodex-link-supervisor-test",
    now: () => current,
    setTimer: callback => { timers.push(callback); return 1 as unknown as ReturnType<typeof setInterval>; },
    clearTimer: () => {},
    random: () => 0.5,
  });
  supervisor.start();
  current = 5_000;
  timers[0]!();
  fake.children[0]!.stderr = "client_loop: send disconnect: Broken pipe";
  fake.children[0]!.resolve(255);
  await Promise.resolve();
  await Promise.resolve();
  current = 300_000;
  timers[0]!();
  expect(fake.children).toHaveLength(2);
  const stderr = deferred<string>();
  Object.defineProperty(fake.children[1]!.child, "stderr", { value: stderr.promise });
  current = 305_000;
  fake.children[1]!.resolve(255);
  await Promise.resolve();
  await Promise.resolve();
  // The outage limit is reached while the exit's stderr is still being read.
  timers[0]!();
  expect(supervisor.status()[0]!.state).toMatchObject({ kind: "reconnecting", since: 5_000 });
  stderr.resolve("Host key verification failed.");
  await Promise.resolve();
  await Promise.resolve();
  const failed = supervisor.status()[0]!.state;
  expect(failed).toEqual({ kind: "failed", since: 305_000, reason: "hostkey" });
  for (; current < 2 * 60 * 60_000; current += 10_000) timers[0]!();
  expect(fake.children).toHaveLength(2);
  expect(supervisor.status()[0]!.state).toEqual(failed);
  await supervisor.stop();
});

test("reconnect restarts a Home tunnel at once, from a failed state or over a live child", async () => {
  const fake = fakeRunner();
  const timers: Array<() => void> = [];
  let current = 0;
  const store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"), record("client-initiated", "lnk_fedcba9876543210"));
  const supervisor = createLinkSupervisor({
    readStore: () => store,
    runner: fake.runner,
    pidfileDir: "/tmp/opencodex-link-supervisor-test",
    now: () => current,
    setTimer: callback => { timers.push(callback); return 1 as unknown as ReturnType<typeof setInterval>; },
    clearTimer: () => {},
  });
  expect(await supervisor.reconnect("lnk_0123456789abcdef")).toBe(false);
  supervisor.start();
  current = 5_000;
  timers[0]!();
  fake.children[0]!.stderr = "Error: remote port forwarding failed for listen port 19002";
  fake.children[0]!.resolve(255);
  await Promise.resolve();
  await Promise.resolve();
  expect(supervisor.status()[0]!.state).toMatchObject({ kind: "failed", retryAt: 65_000 });
  current = 10_000;
  expect(await supervisor.reconnect("lnk_0123456789abcdef")).toBe(true);
  expect(fake.children).toHaveLength(2);
  expect(supervisor.status()[0]!.state).toEqual({ kind: "connecting", since: 10_000 });
  current = 12_000;
  expect(await supervisor.reconnect("lnk_0123456789abcdef")).toBe(true);
  await expect(fake.children[1]!.child.exited).resolves.toBe(143);
  expect(fake.children).toHaveLength(3);
  expect(supervisor.status()[0]).toMatchObject({ state: { kind: "connecting", since: 12_000 }, pid: fake.children[2]!.child.pid });
  expect(await supervisor.reconnect("lnk_fedcba9876543210")).toBe(false);
  expect(await supervisor.reconnect("lnk_0000000000000000")).toBe(false);
  expect(fake.children).toHaveLength(3);
  await supervisor.stop();
  expect(await supervisor.reconnect("lnk_0123456789abcdef")).toBe(false);
});

test("an old exit still draining after a reconnect never rewrites the new child's state", async () => {
  const fake = fakeRunner();
  const timers: Array<() => void> = [];
  let current = 0;
  const store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"));
  const supervisor = createLinkSupervisor({
    readStore: () => store,
    runner: fake.runner,
    pidfileDir: "/tmp/opencodex-link-supervisor-test",
    now: () => current,
    setTimer: callback => { timers.push(callback); return 1 as unknown as ReturnType<typeof setInterval>; },
    clearTimer: () => {},
    random: () => 0.5,
  });
  supervisor.start();
  current = 5_000;
  timers[0]!();
  const oldStderr = deferred<string>();
  Object.defineProperty(fake.children[0]!.child, "stderr", { value: oldStderr.promise });
  fake.children[0]!.resolve(255);
  await Promise.resolve();
  await Promise.resolve();
  current = 6_000;
  expect(await supervisor.reconnect("lnk_0123456789abcdef")).toBe(true);
  expect(fake.children).toHaveLength(2);
  fake.children[1]!.stderr = "client_loop: send disconnect: Broken pipe";
  fake.children[1]!.resolve(255);
  await Promise.resolve();
  await Promise.resolve();
  const reconnecting = supervisor.status()[0]!.state;
  expect(reconnecting).toMatchObject({ kind: "reconnecting", since: 6_000, retryAt: 7_000 });
  oldStderr.resolve("Host key verification failed.");
  await Promise.resolve();
  await Promise.resolve();
  expect(supervisor.status()[0]!.state).toEqual(reconnecting);
  current = 7_000;
  timers[0]!();
  expect(fake.children).toHaveLength(3);
  await supervisor.stop();
});

test("overlapping reconnects for one link restart it once and keep the new child supervised", async () => {
  const fake = fakeRunner();
  const timers: Array<() => void> = [];
  let current = 0;
  const store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"));
  const supervisor = createLinkSupervisor({
    readStore: () => store,
    runner: fake.runner,
    pidfileDir: "/tmp/opencodex-link-supervisor-test",
    now: () => current,
    setTimer: callback => { timers.push(callback); return 1 as unknown as ReturnType<typeof setInterval>; },
    clearTimer: () => {},
  });
  supervisor.start();
  current = 5_000;
  timers[0]!();
  // The live child takes a while to exit after SIGTERM.
  (fake.children[0]!.child as { kill: () => void }).kill = () => {};
  current = 8_000;
  const first = supervisor.reconnect("lnk_0123456789abcdef");
  const second = supervisor.reconnect("lnk_0123456789abcdef");
  fake.children[0]!.resolve(143);
  expect(await Promise.all([first, second])).toEqual([true, true]);
  expect(fake.children).toHaveLength(2);
  expect(supervisor.status()[0]).toMatchObject({ state: { kind: "connecting", since: 8_000 }, pid: fake.children[1]!.child.pid });
  current = 13_000;
  timers[0]!();
  expect(supervisor.status()[0]!.state).toEqual({ kind: "connected", since: 13_000 });
  await supervisor.stop();
});

test("a reload neither skips the reconnect backoff nor a failed link's retry delay", async () => {
  const fake = fakeRunner();
  const timers: Array<() => void> = [];
  let current = 0;
  const store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"));
  const supervisor = createLinkSupervisor({
    readStore: () => store,
    runner: fake.runner,
    pidfileDir: "/tmp/opencodex-link-supervisor-test",
    now: () => current,
    setTimer: callback => { timers.push(callback); return 1 as unknown as ReturnType<typeof setInterval>; },
    clearTimer: () => {},
    random: () => 0.5,
  });
  supervisor.start();
  current = 5_000;
  timers[0]!();
  fake.children[0]!.stderr = "client_loop: send disconnect: Broken pipe";
  fake.children[0]!.resolve(255);
  await Promise.resolve();
  await Promise.resolve();
  expect(supervisor.status()[0]!.state).toMatchObject({ kind: "reconnecting", retryAt: 6_000 });
  await supervisor.reload();
  expect(fake.children).toHaveLength(1);
  current = 6_000;
  timers[0]!();
  expect(fake.children).toHaveLength(2);
  fake.children[1]!.stderr = "Error: remote port forwarding failed for listen port 19002";
  fake.children[1]!.resolve(255);
  await Promise.resolve();
  await Promise.resolve();
  expect(supervisor.status()[0]!.state).toEqual({
    kind: "failed", since: 6_000, reason: "forward", retryAt: 66_000, inFlight: false, detail: "remote_forward_conflict",
  });
  await supervisor.reload();
  expect(fake.children).toHaveLength(2);
  await supervisor.stop();
});

test("the Home's -R supervisor keeps the retry cadence when ssh cannot be started", async () => {
  const fake = fakeRunner();
  let spawnError: Error | null = null;
  const runner: SshRunner = {
    ...fake.runner,
    spawnTunnel(argv) {
      if (spawnError) throw spawnError;
      return fake.runner.spawnTunnel(argv);
    },
  };
  const timers: Array<() => void> = [];
  let current = 0;
  const store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"));
  const supervisor = createLinkSupervisor({
    readStore: () => store,
    runner,
    pidfileDir: "/tmp/opencodex-link-supervisor-test",
    now: () => current,
    setTimer: callback => { timers.push(callback); return 1 as unknown as ReturnType<typeof setInterval>; },
    clearTimer: () => {},
  });
  supervisor.start();
  current = 5_000;
  timers[0]!();
  fake.children[0]!.stderr = "Error: remote port forwarding failed for listen port 19002";
  fake.children[0]!.resolve(255);
  await Promise.resolve();
  await Promise.resolve();
  spawnError = new Error("spawn ssh ENOENT");
  current = 65_000;
  timers[0]!();
  // A retry that cannot even start counts as a failed retry and keeps the peer's last answer,
  // because it learned nothing new about the link; the Home's forward retry stays one minute.
  expect(supervisor.status()[0]!.state).toEqual({
    kind: "failed", since: 5_000, reason: "forward", retryAt: 125_000, inFlight: false, retries: 1, detail: "remote_forward_conflict",
  });
  spawnError = null;
  current = 125_000;
  timers[0]!();
  expect(fake.children).toHaveLength(2);
  await supervisor.stop();
});

test("an exit whose stderr cannot be read still reaches the reducer", async () => {
  const fake = fakeRunner();
  const timers: Array<() => void> = [];
  let current = 0;
  const store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"));
  const supervisor = createLinkSupervisor({
    readStore: () => store,
    runner: fake.runner,
    pidfileDir: "/tmp/opencodex-link-supervisor-test",
    now: () => current,
    setTimer: callback => { timers.push(callback); return 1 as unknown as ReturnType<typeof setInterval>; },
    clearTimer: () => {},
    random: () => 0.5,
  });
  supervisor.start();
  current = 5_000;
  timers[0]!();
  // The runner rejects stderr once it passes its size cap.
  const unreadable = Promise.reject(new Error("ssh stderr exceeded its limit"));
  unreadable.catch(() => {});
  Object.defineProperty(fake.children[0]!.child, "stderr", { value: unreadable });
  fake.children[0]!.resolve(255);
  for (let turn = 0; turn < 4; turn += 1) await Promise.resolve();
  expect(supervisor.status()[0]!.state).toMatchObject({ kind: "reconnecting", since: 5_000, retryAt: 6_000 });
  await supervisor.stop();
});

test("reaps a pidfile only after an exact Linux argv match", () => {
  const fake = fakeRunner();
  const store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"));
  const pidfile = { version: 1 as const, linkId: store.links[0]!.id, pid: 99, argv: ["ssh", "-N"] };
  let killed = 0;
  const supervisor = createLinkSupervisor({
    readStore: () => store,
    runner: fake.runner,
    pidfileDir: "/tmp/opencodex-link-supervisor-test",
    readPidfile: () => pidfile,
    readProcessArgv: () => ["ssh", "-N"],
    killProcess: () => { killed += 1; },
    platform: "linux",
  });
  supervisor.start();
  expect(killed).toBe(1);
  fake.children[0]!.resolve(143);
  return supervisor.stop();
});

test("reload spawns a newly added hub link with the reverse forward argv", async () => {
  const fake = fakeRunner();
  let store = baseStore();
  const supervisor = createLinkSupervisor({ readStore: () => store, runner: fake.runner, pidfileDir: "/tmp/opencodex-link-supervisor-test" });
  supervisor.start();
  store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"));
  await supervisor.reload();
  expect(fake.children).toHaveLength(1);
  expect(fake.children[0]!.child.argv).toContain("-R");
  expect(fake.children[0]!.child.argv).toContain("127.0.0.1:19002:127.0.0.1:19001");
  fake.children[0]!.resolve(143);
  await supervisor.stop();
});

test("reload stops a child whose link record was removed", async () => {
  const fake = fakeRunner();
  let store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"));
  const supervisor = createLinkSupervisor({ readStore: () => store, runner: fake.runner, pidfileDir: "/tmp/opencodex-link-supervisor-test" });
  supervisor.start();
  store = baseStore();
  await supervisor.reload();
  await expect(fake.children[0]!.child.exited).resolves.toBe(143);
  expect(supervisor.status()).toEqual([]);
  await supervisor.stop();
});

test("reload kills the old child and respawns when a link tunnel port changes", async () => {
  const fake = fakeRunner();
  let store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"));
  const supervisor = createLinkSupervisor({ readStore: () => store, runner: fake.runner, pidfileDir: "/tmp/opencodex-link-supervisor-test" });
  supervisor.start();
  const oldChild = fake.children[0]!.child;
  store = baseStore({ ...record("hub-initiated", "lnk_0123456789abcdef"), tunnelPort: 19003 });
  await supervisor.reload();
  expect(await oldChild.exited).toBe(143);
  expect(fake.children).toHaveLength(2);
  expect(fake.children[1]!.child.argv).toContain("127.0.0.1:19003:127.0.0.1:19001");
  fake.children[1]!.resolve(143);
  await supervisor.stop();
});

test("reload after stop is a no-op", async () => {
  const fake = fakeRunner();
  let store = baseStore();
  const supervisor = createLinkSupervisor({ readStore: () => store, runner: fake.runner, pidfileDir: "/tmp/opencodex-link-supervisor-test" });
  supervisor.start();
  await supervisor.stop();
  store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"));
  await supervisor.reload();
  expect(fake.children).toHaveLength(0);
});

test("concurrent reload calls spawn a newly added link once", async () => {
  const fake = fakeRunner();
  let store = baseStore();
  const supervisor = createLinkSupervisor({ readStore: () => store, runner: fake.runner, pidfileDir: "/tmp/opencodex-link-supervisor-test" });
  supervisor.start();
  store = baseStore(record("hub-initiated", "lnk_0123456789abcdef"));
  await Promise.all([supervisor.reload(), supervisor.reload()]);
  expect(fake.children).toHaveLength(1);
  fake.children[0]!.resolve(143);
  await supervisor.stop();
});

test("a reload requested during a reload runs once after the current reload", async () => {
  const fake = fakeRunner();
  const first = record("hub-initiated", "lnk_0123456789abcdef");
  const second = record("hub-initiated", "lnk_fedcba9876543210");
  let store = baseStore(first);
  const supervisor = createLinkSupervisor({ readStore: () => store, runner: fake.runner, pidfileDir: "/tmp/opencodex-link-supervisor-test" });
  supervisor.start();
  store = baseStore(second);
  const firstReload = supervisor.reload();
  await Promise.resolve();
  store = baseStore(second, { ...record("hub-initiated", "lnk_abcdef0123456789"), tunnelPort: 19003 });
  const secondReload = supervisor.reload();
  fake.children[0]!.resolve(143);
  await Promise.all([firstReload, secondReload]);
  expect(fake.children).toHaveLength(3);
  await supervisor.stop();
});

test("reconciles unowned link keys at supervisor start without logging secrets", async () => {
  const fake = fakeRunner();
  const revoked: string[] = [];
  const warnings: string[] = [];
  const store = baseStore({ ...record("client-initiated", "lnk_0123456789abcdef"), apiKeyId: "kept-key" });
  const supervisor = createLinkSupervisor({
    readStore: () => store,
    runner: fake.runner,
    pidfileDir: "/tmp/opencodex-link-supervisor-test",
    apiKeys: () => [
      { id: "orphan-key", name: "link:old" },
      { id: "kept-key", name: "link:home" },
      { id: "other-key", name: "other" },
    ],
    revokeApiKey: id => { revoked.push(id); return true; },
    warn: message => warnings.push(message),
  });
  await supervisor.ensureStarted();
  expect(revoked).toEqual(["orphan-key"]);
  expect(warnings[0]).toContain("orphan-key");
  expect(warnings[0]).not.toContain("link:old");
  await supervisor.stop();
});

test.skipIf(process.platform === "win32" || !Bun.which("curl"))("a stalled reverse forward is replaced after SSH reconnect, while a responding forward is kept", async () => {
  const home = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: req => {
    const path = new URL(req.url).pathname;
    if (req.headers.get("authorization") !== "Bearer fixture") return new Response(null, { status: 401 });
    return Response.json(path === "/v1/catalog" ? { models: ["fixture-model"] } : { output: "fixture-reply" });
  } });
  const reserved = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
  let stale: typeof reserved | undefined;
  const link = { ...record("hub-initiated", "lnk_0123456789abcdef"), tunnelPort: reserved.port };
  const fake = fakeRunner();
  const real = createSshRunner();
  let reverse: ReturnType<typeof Bun.serve> | undefined;
  let probe: Promise<unknown> | undefined;
  let current = 0;
  let tick = () => {};
  const supervisor = createLinkSupervisor({
    readStore: () => ({ ...baseStore(link), listenerPort: home.port! }),
    runner: {
      run(argv, options) {
        // Emulate the pinned SSH control connection, but run the actual remote curl command.
        const result = real.run(["sh", "-c", argv.at(-1)!], options);
        probe = result;
        return result;
      },
      spawnTunnel(argv) {
        if (fake.children.length !== 1) {
          reverse = Bun.serve({ hostname: "127.0.0.1", port: link.tunnelPort,
            fetch: req => fetch(new Request(new URL(new URL(req.url).pathname, home.url), req)),
          });
        } else {
          stale = Bun.listen({ hostname: "127.0.0.1", port: link.tunnelPort, socket: { data() {} } });
        }
        const child = fake.runner.spawnTunnel(argv);
        const forward = reverse;
        const kill = child.kill;
        child.kill = signal => {
          if (forward) { void forward.stop(true); reverse = undefined; }
          else stale?.stop(true);
          kill(signal);
        };
        return child;
      },
    },
    now: () => current,
    setTimer: callback => { tick = callback; return 1 as unknown as ReturnType<typeof setInterval>; },
    clearTimer: () => {}, readPidfile: () => null, writePidfile: () => {}, removePidfile: () => {}, sshCapture: () => null,
  });
  const settle = async () => { for (let turn = 0; turn < 20; turn++) await Bun.sleep(10); };
  const throughForward = (path: string, method = "GET") => fetch(`http://127.0.0.1:${link.tunnelPort}${path}`, {
    method, headers: { authorization: "Bearer fixture" }, signal: AbortSignal.timeout(600),
  });
  try {
    // Release the reserved port for the initial healthy forward. The second spawn installs a live but stalled socket.
    reserved.stop(true);
    supervisor.start();
    expect(await (await throughForward("/v1/catalog")).json()).toEqual({ models: ["fixture-model"] });
    expect(await supervisor.reconnect(link.id)).toBe(true);
    current += 20_000;
    tick();
    expect(supervisor.status()[0]).toMatchObject({ state: { kind: "connected" } });
    await expect(throughForward("/v1/catalog")).rejects.toThrow();
    await probe;
    await settle();
    current += 10_000;
    tick();
    await probe;
    await settle();
    await probe;
    await settle();
    expect(fake.children).toHaveLength(3);
    expect(await (await throughForward("/v1/catalog")).json()).toEqual({ models: ["fixture-model"] });
    expect(await (await throughForward("/v1/responses", "POST")).json()).toEqual({ output: "fixture-reply" });
    const denied = await fetch(`http://127.0.0.1:${link.tunnelPort}/v1/catalog`);
    expect(denied.status).toBe(401);
    for (let turn = 0; turn < 3; turn++) {
      current += 60_000;
      tick();
      await probe;
      await settle();
    }
    expect(fake.children).toHaveLength(3);
  } finally {
    await supervisor.stop();
    await home.stop(true);
  }
}, 25_000);

const probeTimeout: SshRunResult = { code: 28, stdout: "000", stderr: "" };
const unknownProbe: SshRunResult = { code: 255, stdout: "", stderr: "Connection reset" };
function forwardReviewHarness(homePort: number, run: () => Promise<SshRunResult>, tunnelPort = 19002) {
  const link = { id: "lnk_0123456789abcdef", alias: "child.example", direction: "hub-initiated", tunnelPort,
    apiKeyId: "fixture-key", hostKeyFingerprint: "SHA256:abcdefghijklmnop", createdAt: "2026-09-25T00:00:00.000Z" } as const;
  let clock = 0;
  let tick = () => {};
  const exits: Array<(code: number) => void> = [];
  const killed: number[] = [];
  const supervisor = createLinkSupervisor({
    readStore: () => ({ version: 1, listenerPort: homePort, links: [link] }),
    runner: { run, spawnTunnel(argv) {
      const pid = exits.length + 1;
      const exit = Promise.withResolvers<number>();
      exits.push(exit.resolve);
      return { pid, argv, exited: exit.promise, kill() { killed.push(pid); exit.resolve(143); } };
    } },
    now: () => clock, random: () => 0, setTimer: fn => { tick = fn; return 1 as unknown as ReturnType<typeof setInterval>; },
    clearTimer() {}, readPidfile: () => null, writePidfile() {}, removePidfile() {}, sshCapture: () => null,
  });
  return { supervisor, exits, killed, link, advance(ms: number) { clock += ms; tick(); } };
}

async function waitForProbe(check: () => boolean) {
  for (let i = 0; i < 100 && !check(); i++) await Bun.sleep(5);
  expect(check()).toBe(true);
}

test.skipIf(process.platform === "win32" || !Bun.which("curl"))("a responsive forward must survive a temporary stall on the Home listener", async () => {
  let homeResponds = false;
  let relayed = 0;
  const home = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch(req) {
    if (homeResponds) return new Response(null, { status: 401 });
    return new Promise<Response>(resolve => req.signal.addEventListener("abort", () => resolve(new Response(null, { status: 503 })), { once: true }));
  } });
  // The reverse path stays connected to the correct Home throughout; only Home HTTP is stalled.
  const forward = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch(req) {
    relayed++;
    return fetch(new URL("/readyz", home.url), { signal: req.signal });
  } });
  const runner = createSshRunner();
  let runs = 0;
  let pending: Promise<SshRunResult> | undefined;
  const h = forwardReviewHarness(home.port!, () => {
    runs++;
    return pending = runner.run(["curl", "-q", "--noproxy", "*", "--silent", "--max-time", "0.2", "--output", "/dev/null", "--write-out", "%{http_code}", String(forward.url)]).then(result => {
      expect(result).toMatchObject(runs <= 2 ? probeTimeout : { code: 0, stdout: "401" });
      if (runs === 2) homeResponds = true;
      return result;
    });
  }, forward.port);
  try {
    h.supervisor.start();
    h.advance(15_000);
    await pending;
    await Bun.sleep(30);
    h.advance(10_000);
    await pending;
    await Bun.sleep(100);
    expect(h.killed).toEqual([]);
    expect(relayed).toBe(3);
    expect((await fetch(forward.url)).status).toBe(401);
  } finally { await h.supervisor.stop(); await forward.stop(true); await home.stop(true); }
});

test("real authenticated admission rearms recovery after the replacement SSH probe is inconclusive", async () => {
  const home = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response(null, { status: 401 }) });
  let runs = 0;
  const h = forwardReviewHarness(home.port!, async () => {
    runs++;
    return h.exits.length === 2 ? unknownProbe : probeTimeout;
  });
  try {
    h.supervisor.start();
    h.advance(15_000);
    await waitForProbe(() => runs === 1);
    await Bun.sleep(10);
    h.advance(10_000);
    await waitForProbe(() => h.exits.length === 2);
    const initialRuns = runs;
    h.advance(15_000);
    await waitForProbe(() => runs === initialRuns + 1);
    await Bun.sleep(10);
    h.supervisor.notifyAuthenticatedRequest?.(h.link.apiKeyId, h.supervisor.connectionGeneration?.(h.link.id));
    h.exits[1]!(255);
    await Bun.sleep(10);
    h.advance(5_000);
    expect(h.exits).toHaveLength(3);
    h.advance(15_000);
    await waitForProbe(() => runs === initialRuns + 2);
    await Bun.sleep(10);
    h.advance(10_000);
    await Bun.sleep(100);
    expect(h.exits).toHaveLength(4);
  } finally { await h.supervisor.stop(); await home.stop(true); }
});
test("one replacement for a continuing stall despite an old or unbound catalogue admission", async () => {
  const home = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response(null, { status: 401 }) });
  let runs = 0;
  const h = forwardReviewHarness(home.port!, async () => { runs++; return probeTimeout; });
  try {
    h.supervisor.start();
    const original = h.supervisor.connectionGeneration?.(h.link.id);
    h.advance(15_000);
    await waitForProbe(() => runs === 1);
    await Bun.sleep(10);
    h.advance(10_000);
    await waitForProbe(() => h.exits.length === 2);
    h.supervisor.notifyAuthenticatedRequest?.(h.link.apiKeyId, original);
    h.supervisor.notifyAuthenticatedRequest?.(h.link.apiKeyId);
    const initialRuns = runs;
    h.advance(15_000);
    await waitForProbe(() => runs === initialRuns + 1);
    await Bun.sleep(10);
    h.advance(60_000);
    h.advance(60_000);
    expect(runs).toBe(initialRuns + 1);
    expect(h.exits).toHaveLength(2);
    expect(h.killed).toEqual([1]);
  } finally { await h.supervisor.stop(); await home.stop(true); }
});

test("a late probe result cannot stop the SSH generation created by manual reconnect", async () => {
  const home = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => new Response(null, { status: 401 }) });
  let runs = 0;
  const late = Promise.withResolvers<SshRunResult>();
  const h = forwardReviewHarness(home.port!, async () => ++runs <= 2 ? probeTimeout : late.promise);
  try {
    h.supervisor.start();
    h.advance(15_000);
    await waitForProbe(() => runs === 1);
    await Bun.sleep(10);
    h.advance(10_000);
    await waitForProbe(() => runs === 3);
    expect(await h.supervisor.reconnect(h.link.id)).toBe(true);
    late.resolve(probeTimeout);
    await Bun.sleep(30);
    expect(h.killed).toEqual([1]);
    expect(h.exits).toHaveLength(2);
  } finally { await h.supervisor.stop(); await home.stop(true); }
});

test.skipIf(process.platform === "win32" || !Bun.which("curl"))("a Home-only stall during confirmation must not replace a working forward", async () => {
  let acceptHomeProbe = false;
  let healthy = false;
  let forwarded = 0;
  let direct = 0;
  const home = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch(req) {
    const throughForward = req.headers.get("x-fixture-forwarded") === "yes";
    if (throughForward) forwarded++;
    else direct++;
    if (healthy || acceptHomeProbe) return new Response(null, { status: 401 });
    return new Promise<Response>(resolve => req.signal.addEventListener("abort", () => resolve(new Response(null, { status: 503 })), { once: true }));
  } });
  const forward = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch(req) {
    return fetch(new URL("/readyz", home.url), { signal: req.signal, headers: { "x-fixture-forwarded": "yes" } });
  } });
  const real = createSshRunner();
  let runs = 0;
  let pending: Promise<SshRunResult> | undefined;
  const h = forwardReviewHarness(home.port!, () => {
    runs++;
    // The Home answered once, then becomes unresponsive before the separate SSH exec reaches it.
    if (runs === 3) acceptHomeProbe = false;
    return pending = real.run(["curl", "-q", "--noproxy", "*", "--silent", "--max-time", "0.3", "--output", "/dev/null", "--write-out", "%{http_code}", String(forward.url)]).then(result => {
      expect(result).toMatchObject(probeTimeout);
      if (runs === 2) acceptHomeProbe = true;
      return result;
    });
  }, forward.port);
  try {
    h.supervisor.start();
    h.advance(15_000);
    await pending;
    await Bun.sleep(20);
    h.advance(10_000);
    await pending;
    await waitForProbe(() => runs === 3);
    await pending;
    await Bun.sleep(100);
    expect(direct).toBeGreaterThanOrEqual(2);
    expect(forwarded).toBe(3);
    healthy = true;
    expect((await fetch(forward.url)).status).toBe(401);
    await Bun.sleep(50);
    expect(h.killed).toEqual([]);
  } finally { await h.supervisor.stop(); await forward.stop(true); await home.stop(true); }
});
test("a failed local sample vetoes replacement even if Home recovers before confirmation ends", async () => {
  let runs = 0;
  let localSamples = 0;
  const missed = Promise.withResolvers<void>();
  const home = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch() {
    if (runs === 3 && ++localSamples === 2) {
      missed.resolve();
      return new Response(null, { status: 503 });
    }
    return new Response(null, { status: 401 });
  } });
  const confirmation = Promise.withResolvers<SshRunResult>();
  const h = forwardReviewHarness(home.port!, async () => ++runs < 3 ? probeTimeout : confirmation.promise);
  try {
    h.supervisor.start();
    h.advance(15_000);
    await waitForProbe(() => runs === 1);
    await Bun.sleep(10);
    h.advance(10_000);
    await waitForProbe(() => runs === 3);
    // The first local sample answers, then the periodic one fails while SSH is pending.
    await Promise.race([missed.promise, Bun.sleep(1_750)]);
    expect(localSamples).toBeGreaterThanOrEqual(2);
    expect((await fetch(home.url)).status).toBe(401);
    confirmation.resolve(probeTimeout);
    await Bun.sleep(75);
    expect(h.killed).toEqual([]);
  } finally { confirmation.resolve(probeTimeout); await h.supervisor.stop(); await home.stop(true); }
});

test.skipIf(process.platform === "win32" || !Bun.which("curl"))("missed Home sampling deadlines during an event-loop stall veto replacement", async () => {
  let inConfirmation = false;
  let stalledAt = 0;
  let resumedAt = 0;
  let localSamples = 0;
  const aboutToStall = new Int32Array(new SharedArrayBuffer(4));
  const home = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch(req) {
    const isForwarded = req.headers.get("x-fixture-forwarded") === "yes";
    if (inConfirmation && !isForwarded) localSamples++;
    if (inConfirmation && isForwarded && stalledAt === 0) {
      return new Promise<Response>(resolve => setTimeout(() => {
        stalledAt = performance.now();
        Atomics.wait(aboutToStall, 0, 0, 5_500);
        resumedAt = performance.now();
        resolve(new Response(null, { status: 401 }));
      }, 50));
    }
    return new Response(null, { status: 401 });
  } });
  // Relay bytes in a distinct process: the Home event loop can stall, the reverse relay cannot.
  const relay = Bun.spawn([process.execPath, "-e", `
    const { connect, createServer } = require('node:net');
    const server = createServer(peer => {
      const upstream = connect(${home.port!}, '127.0.0.1');
      upstream.on('error', () => peer.destroy());
      peer.on('error', () => upstream.destroy());
      upstream.on('close', () => peer.destroy());
      peer.on('close', () => upstream.destroy());
      peer.pipe(upstream).pipe(peer);
    });
    server.listen(0, '127.0.0.1', () => console.log(server.address().port));
  `], { stdout: "pipe", stderr: "inherit" });
  let h: ReturnType<typeof forwardReviewHarness> | undefined;
  try {
    const reader = relay.stdout.getReader();
    const { value } = await reader.read().finally(() => reader.releaseLock());
    const port = Number(new TextDecoder().decode(value).trim());
    expect(port).toBeGreaterThan(0);
    const real = createSshRunner();
    let runs = 0;
    let pending: Promise<SshRunResult> | undefined;
    h = forwardReviewHarness(home.port!, async () => {
      if (++runs < 3) return probeTimeout;
      inConfirmation = true;
      return pending = real.run(["curl", "-q", "--noproxy", "*", "--silent", "--max-time", "5", "--output", "/dev/null", "--write-out", "%{http_code}", "-H", "x-fixture-forwarded: yes", `http://127.0.0.1:${port}/readyz`], { timeoutMs: 20_000 });
    }, port);
    h.supervisor.start();
    h.advance(15_000);
    await waitForProbe(() => runs === 1);
    await Bun.sleep(10);
    h.advance(10_000);
    await waitForProbe(() => runs === 3);
    expect(await pending).toMatchObject(probeTimeout);
    await Bun.sleep(100);
    expect(resumedAt - stalledAt).toBeGreaterThan(5_000);
    expect(localSamples).toBeGreaterThan(0);
    expect((await fetch(`http://127.0.0.1:${port}/readyz`)).status).toBe(401);
    expect(h.killed).toEqual([]);
  } finally {
    await h?.supervisor.stop();
    relay.kill();
    await relay.exited;
    await home.stop(true);
  }
}, 15_000);
