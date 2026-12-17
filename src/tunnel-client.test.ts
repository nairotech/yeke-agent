/**
 * The sample path from the agent's side, against a REAL socket.
 *
 * What is measured here is everything `wire.test.ts` cannot see, because all of
 * it is about a connection: whether the collector is started at all, what the
 * control plane receives and in which order, what a reconnect does to the
 * dictionary, and what happens to the frame that was waiting for its partner
 * when the socket died.
 *
 * The control plane is a `ws` server in this process. It is not a stub of the
 * agent's expectations: it speaks the same `welcome` the real one does and it
 * records the bytes as they arrive, in arrival ORDER — which is the one thing a
 * message/payload pair depends on and the one thing a mock built out of method
 * calls would silently get right.
 *
 * The apiserver, on the other hand, is deliberately unreachable (a kubeconfig
 * pointing at a closed port). Nothing here needs it, and the `/version` line the
 * agent logs on connect is that fact being reported rather than hidden.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFile, execFileSync } from "node:child_process";
import { X509Certificate, createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import {
  createServer as createHttpServer,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import { createServer as createHttpsServer, type Server as HttpsServer } from "node:https";
import { createServer as createNetServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import type { AddressInfo } from "node:net";
import type { Duplex } from "node:stream";
import { WebSocketServer, type WebSocket as CoreSocket } from "ws";
import {
  RESPONSE_CREDIT_WINDOW_BYTES,
  SAMPLE_FRAME_REQUEST_ID,
  decodeBodyFrame,
  decodeSampleFrame,
  parseControlMessage,
  serializeControlMessage,
  type ControlMessage,
  type HelloMessage,
  type SampleMessage,
} from "@nairotech/yeke-tunnel";
import type { AgentConfig } from "./config.js";
import {
  type ChainTlsFixture,
  createChainTlsFixture,
  createExpiredRootCert,
  createRootCert,
  opensslAvailable,
} from "./core-ca-fixture.js";

const run = promisify(execFile);
import {
  TunnelClient,
  type CollectorFactory,
  type MetricsCollector,
} from "./tunnel-client.js";
import {
  type Entity,
  type InternalFrame,
  type MetricName,
  type Sample,
  type SampleSink,
  packFrame,
} from "./metrics/types.js";

const START_MS = Date.parse("2026-09-09T00:00:00.000Z");
const PERIOD_MS = 30_000;

/**
 * Waits for a condition, not for a duration.
 *
 * The things this file waits on are all events in another process's socket
 * (a connection, a message, a reconnect), and a fixed sleep long enough for a
 * slow machine is a test that measures the machine. The deadline exists only so
 * a broken build fails with a sentence instead of hanging.
 */
async function until(what: string, predicate: () => boolean): Promise<void> {
  const deadline = Date.now() + 5_000;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting until ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}

/**
 * Gives the agent room to do the WRONG thing.
 *
 * Used only by the negative probes ("no frame is sent", "no collector starts").
 * A negative assertion made in the same turn as the trigger would pass even if
 * the code were about to violate it on the next tick.
 */
async function settle(): Promise<void> {
  for (let turn = 0; turn < 20; turn += 1) await new Promise((resolve) => setTimeout(resolve, 5));
}

interface Received {
  readonly control?: ControlMessage;
  readonly binary?: Buffer;
  /**
   * The exact bytes a control message arrived as, before `parseControlMessage`
   * ran it through the installed `@nairotech/yeke-tunnel` zod schema and
   * STRIPPED whatever field that schema does not know about.
   *
   * K15's `hello.coreCaRoots` was exactly such a field while this repository
   * was pinned to tunnel 5.0.0, and `.control` alone could not show it,
   * because by the time a test reads `.control` the stripping has already
   * happened. The pin has been 5.1.0 (which knows the field) since 16.09.2026;
   * the K15 tests keep reading the raw bytes, which is still the stricter
   * measurement: it is what core's parser receives. Undefined for a binary
   * frame.
   */
  readonly raw?: string;
}

/** The raw `hello` this fake core received, parsed WITHOUT the schema's stripping — see `Received.raw`. */
function rawHello(core: FakeCore): { readonly coreCaRoots?: unknown } {
  const entry = core.received.find((received) => received.control?.t === "hello");
  assert.ok(entry?.raw, "no `hello` control message was received");
  return JSON.parse(entry.raw) as { coreCaRoots?: unknown };
}

interface FakeCore {
  readonly url: string;
  readonly received: Received[];
  /** Connections accepted so far; a reconnect is this number going up. */
  readonly sessions: number;
  samples(): { message: SampleMessage; payload: Buffer }[];
  send(message: ControlMessage): void;
  /** Drops the current session the way a control plane restart does. */
  drop(): void;
  close(): Promise<void>;
}

async function fakeCore(protocol: number | undefined): Promise<FakeCore> {
  const server = new WebSocketServer({ host: "127.0.0.1", port: 0 });
  const received: Received[] = [];
  let socket: CoreSocket | undefined;
  let sessions = 0;

  server.on("connection", (connection) => {
    sessions += 1;
    socket = connection;
    connection.on("message", (data, isBinary) => {
      if (isBinary) {
        received.push({ binary: Buffer.from(data as Buffer) });
        return;
      }
      const raw = data.toString();
      received.push({ control: parseControlMessage(raw), raw });
    });
    connection.send(
      serializeControlMessage({
        t: "welcome",
        clusterId: "cluster-1",
        sessionId: `session-${sessions}`,
        ...(protocol === undefined ? {} : { protocol }),
      }),
    );
  });
  await new Promise<void>((resolve) => server.once("listening", resolve));
  const { port } = server.address() as AddressInfo;

  return {
    url: `ws://127.0.0.1:${port}/tunnel`,
    received,
    get sessions() {
      return sessions;
    },
    samples() {
      const found: { message: SampleMessage; payload: Buffer }[] = [];
      for (let index = 0; index < received.length; index += 1) {
        const message = received[index]?.control;
        if (message?.t !== "sample") continue;
        // The pairing rule, asserted rather than assumed: the binary frame is
        // the NEXT thing on the socket, and its reserved request id is what
        // tells a receiver it is not somebody's response body.
        const next = received[index + 1]?.binary;
        assert.ok(next, `the sample message at ${index} was not followed by a binary frame`);
        const decoded = decodeBodyFrame(next);
        assert.equal(decoded?.requestId, SAMPLE_FRAME_REQUEST_ID);
        found.push({ message, payload: Buffer.from(decoded!.payload) });
      }
      return found;
    },
    send(message) {
      socket?.send(serializeControlMessage(message));
    },
    drop() {
      socket?.terminate();
    },
    close: () =>
      new Promise<void>((resolve) => {
        for (const client of server.clients) client.terminate();
        server.close(() => resolve());
      }),
  };
}

let kubeconfigDirectory: string | undefined;

/** A kubeconfig that resolves and points at a closed port; see the file header. */
async function kubeconfig(): Promise<string> {
  if (!kubeconfigDirectory) {
    kubeconfigDirectory = await mkdtemp(join(tmpdir(), "yeke-agent-kubeconfig-"));
    await writeFile(
      join(kubeconfigDirectory, "config"),
      [
        "apiVersion: v1",
        "kind: Config",
        "clusters:",
        "  - name: unreachable",
        "    cluster:",
        "      server: https://127.0.0.1:1",
        "contexts:",
        "  - name: unreachable",
        "    context:",
        "      cluster: unreachable",
        "      user: unreachable",
        "current-context: unreachable",
        "users:",
        "  - name: unreachable",
        "    user:",
        "      token: not-used",
        "",
      ].join("\n"),
    );
  }
  return join(kubeconfigDirectory, "config");
}

let entityCounter = 0;

function podEntity(name: string): Entity {
  entityCounter += 1;
  return {
    id: `pod/uid-${entityCounter}`,
    kind: "pod",
    name,
    namespace: "default",
    uid: `uid-${entityCounter}`,
    node: "node-a",
    attributes: {},
  };
}

let frameCounter = 0;

function frameOf(entities: readonly Entity[], capturedAt: number, metric: MetricName): InternalFrame {
  frameCounter += 1;
  const samples: Sample[] = entities.map((entity) => ({
    entity: entity.id,
    metric,
    value: Math.fround(entity.id.length),
  }));
  return packFrame({
    seq: frameCounter,
    capturedAt,
    entities,
    samples,
    nodes:
      entities.length > 0
        ? [{ node: "node-a", state: "ok", psi: true, ioUnmeasurable: false }]
        : [{ node: "node-a", state: "forbidden", psi: false, ioUnmeasurable: false }],
  });
}

interface Harness {
  readonly core: FakeCore;
  readonly client: TunnelClient;
  /** The sink the collector was handed, once the factory ran. */
  sink: SampleSink | undefined;
  starts: number;
  stops: number;
  /** How many times the reconnect path asked the collector to drain its ring. */
  flushes: number;
  /** What the ring is pretending to hold, for the `resumed` line. */
  queued: number;
  close(): Promise<void>;
}

async function harness(
  options: {
    protocol?: number | undefined;
    metricsEnabled?: boolean;
    kubeconfig?: string;
    /** What the fake collector's `stop()` waits for; a test that needs `stop()` held open passes a gate. */
    collectorStop?: () => Promise<void>;
    /** Fields a test overrides on top of the harness's own config (the lifecycle timeouts). */
    config?: Partial<AgentConfig>;
  } = {},
): Promise<Harness> {
  // `kubeconfig`: a test that needs a REAL (fake) apiserver or a credential
  // plugin passes its own file; everything else keeps the unreachable one.
  process.env.KUBECONFIG = options.kubeconfig ?? (await kubeconfig());
  const core = await fakeCore("protocol" in options ? options.protocol : 5);
  const config: AgentConfig = {
    coreUrl: core.url,
    clusterId: "cluster-1",
    token: "agent-token",
    kubeMode: "kubeconfig",
    reconnectMinMs: 10,
    reconnectMaxMs: 50,
    kubeletInsecureTls: false,
    metricsEnabled: options.metricsEnabled ?? true,
    ...options.config,
  };

  const state = { sink: undefined as SampleSink | undefined, starts: 0, stops: 0, queued: 0, flushes: 0 };
  const createCollector: CollectorFactory = async (context) => {
    state.sink = context.sink;
    const collector: MetricsCollector = {
      start: () => {
        state.starts += 1;
      },
      stop: async () => {
        state.stops += 1;
        await options.collectorStop?.();
      },
      get queuedFrames() {
        return state.queued;
      },
      flush: () => {
        state.flushes += 1;
      },
    };
    return collector;
  };

  const client = new TunnelClient(config, { createCollector });
  await client.start();
  await until("the control plane has a session", () => core.sessions > 0);

  return {
    core,
    client,
    get sink() {
      return state.sink;
    },
    get starts() {
      return state.starts;
    },
    get stops() {
      return state.stops;
    },
    get flushes() {
      return state.flushes;
    },
    set queued(value: number) {
      state.queued = value;
    },
    async close() {
      await client.stop();
      await core.close();
    },
  };
}

test.after(async () => {
  if (kubeconfigDirectory) await rm(kubeconfigDirectory, { recursive: true, force: true });
});

test("a control plane that cannot read samples gets no collector at all", async () => {
  const h = await harness({ protocol: 4 });
  try {
    await settle();
    assert.equal(h.starts, 0, "the collector started against a v4 control plane");
    assert.equal(h.sink, undefined, "the collector was even built");
    assert.deepEqual(h.core.samples(), []);
    // The rest of the tunnel is unaffected: v4 is a supported peer, not a fault.
    assert.equal(h.client.protocolVersion, 4);
  } finally {
    await h.close();
  }
});

test("a v3 control plane (no `protocol` field at all) gets no collector either", async () => {
  const h = await harness({ protocol: undefined });
  try {
    await settle();
    assert.equal(h.client.protocolVersion, 3, "an absent field must read as v3, not as v5");
    assert.equal(h.starts, 0);
  } finally {
    await h.close();
  }
});

test("YEKE_METRICS_ENABLED=false stops the collector before it reads anything", async () => {
  const h = await harness({ metricsEnabled: false });
  try {
    await settle();
    assert.equal(h.client.protocolVersion, 5, "the switch must not affect the handshake");
    assert.equal(h.starts, 0);
    assert.equal(h.sink, undefined, "the factory ran despite the switch");
  } finally {
    await h.close();
  }
});

test("on v5 the collector starts and its first frame carries the whole dictionary", async () => {
  const h = await harness();
  try {
    await until("the collector has started", () => h.starts === 1);
    const sink = h.sink!;
    assert.equal(sink.ready, true);

    const pods = [podEntity("web-1"), podEntity("web-2")];
    // The first frame is held back for its partner: one wire frame per 60
    // seconds carries two samples per entity.
    assert.equal(sink.push(frameOf(pods, START_MS, "cpu.cores")), true);
    await settle();
    assert.deepEqual(h.core.samples(), []);

    assert.equal(sink.push(frameOf(pods, START_MS + PERIOD_MS, "cpu.cores")), true);
    await until("the sample frame arrived", () => h.core.samples().length === 1);

    const [sample] = h.core.samples();
    const decoded = decodeSampleFrame(sample!.message, sample!.payload);
    assert.equal(decoded.seq, 1);
    assert.deepEqual(decoded.sampleTimesMs, [START_MS, START_MS + PERIOD_MS]);
    assert.deepEqual(
      decoded.entities.added.map((entry) => entry.name),
      ["web-1", "web-2"],
    );
    assert.deepEqual(decoded.entityIds, [1, 2]);
    assert.equal(decoded.collector?.state, "active");
    assert.equal(h.client.metricsStats.framesSent, 1);
  } finally {
    await h.close();
  }
});

test("a frame too big for one payload reaches the wire as several, each under the ceiling", async () => {
  const h = await harness();
  try {
    await until("the collector has started", () => h.starts === 1);
    const sink = h.sink!;

    // One metric, two samples: 8 bytes per entity. 9000 entities is 72 000
    // bytes, above the 64 KiB ceiling and below twice it.
    const pods = Array.from({ length: 9000 }, (_, index) => podEntity(`web-${index}`));
    sink.push(frameOf(pods, START_MS, "cpu.cores"));
    sink.push(frameOf(pods, START_MS + PERIOD_MS, "cpu.cores"));
    await until("both parts arrived", () => h.core.samples().length === 2);

    const parts = h.core.samples();
    assert.deepEqual(
      parts.map((part) => part.message.seq),
      [1, 2],
    );
    let entities = 0;
    for (const part of parts) {
      assert.ok(part.payload.byteLength <= 64 * 1024, `a part carries ${part.payload.byteLength}`);
      // Every part decodes on its own — that is what a separate `seq` means.
      entities += decodeSampleFrame(part.message, part.payload).entityIds.length;
    }
    assert.equal(entities, 9000);
  } finally {
    await h.close();
  }
});

test("a collector that can measure nothing still says so, every round", async () => {
  const h = await harness();
  try {
    await until("the collector has started", () => h.starts === 1);
    const sink = h.sink!;

    sink.push(frameOf([], START_MS, "cpu.cores"));
    sink.push(frameOf([], START_MS + PERIOD_MS, "cpu.cores"));
    await until("the empty frame arrived", () => h.core.samples().length === 1);

    const [sample] = h.core.samples();
    assert.equal(sample!.message.columns, 0);
    assert.deepEqual(sample!.message.entityIds, []);
    assert.equal(sample!.message.payloadBytes, 0);
    // A zero-length binary frame is still a frame on the wire, and the receiver
    // pairs it with the message the same way.
    assert.equal(sample!.payload.byteLength, 0);
    assert.deepEqual(sample!.message.collector, {
      state: "forbidden",
      nodes: [{ name: "node-a", state: "forbidden" }],
    });
  } finally {
    await h.close();
  }
});

test("a user request in the queue makes the sink BUSY, and cancelling it frees the queue", async () => {
  const h = await harness();
  try {
    await until("the collector has started", () => h.starts === 1);
    const sink = h.sink!;
    assert.equal(sink.busy, false);

    // A request with a body and no `reqend` stays in flight: the handler is
    // waiting for bytes the control plane has not sent. That is the shape of a
    // queued user request, without needing an apiserver to answer it.
    h.core.send({
      t: "req",
      id: 7,
      method: "GET",
      path: "/api/v1/pods",
      headers: {},
      hasBody: true,
    });
    await until("the request is in flight", () => h.client.inFlightCount === 1);
    assert.equal(sink.busy, true, "a queued user request must delay the sample frame");
    // `ready` is a different question and must not move with it.
    assert.equal(sink.ready, true);

    h.core.send({ t: "cancel", id: 7 });
    await until("the request is gone", () => h.client.inFlightCount === 0);
    assert.equal(sink.busy, false);
  } finally {
    await h.close();
  }
});

// ─── Request bookkeeping: what `busy` counts, and what may erase an entry ────
//
// (Titled after `#inFlight`, the map that held these entries until the
// per-session records of `session.ts`, 12.10.2026.)
//
// 12.10.2026, production: every cluster's sink read `busy` on almost every
// tick, because the control plane's long-lived watches were counted as queued
// requests. `busy` now counts only requests whose response has not started;
// `inFlightCount` still counts every request the agent holds.

/** An apiserver in this process, plain HTTP, that a test scripts per path. */
interface FakeApiserver {
  readonly url: string;
  /** Requests seen, as `METHOD path?query`, in arrival order. */
  readonly seen: string[];
  /** How many request sockets the apiserver saw close (abort reaches here). */
  readonly closed: number;
  close(): Promise<void>;
}

async function fakeApiserver(
  route: (req: IncomingMessage, res: ServerResponse) => void,
): Promise<FakeApiserver> {
  const seen: string[] = [];
  let closed = 0;
  const server = createHttpServer((req, res) => {
    // The agent reads /version on every `open`; answer it so the line is quiet.
    if (req.url === "/version") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ gitVersion: "v1.31.0" }));
      return;
    }
    seen.push(`${req.method} ${req.url}`);
    res.on("close", () => {
      closed += 1;
    });
    route(req, res);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    seen,
    get closed() {
      return closed;
    },
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

/** A kubeconfig in its own directory, pointing at `server`, with the given user block. */
async function kubeconfigFor(server: string, userLines: readonly string[]): Promise<{
  readonly path: string;
  readonly directory: string;
}> {
  const directory = await mkdtemp(join(tmpdir(), "yeke-agent-inflight-"));
  const path = join(directory, "config");
  await writeFile(
    path,
    [
      "apiVersion: v1",
      "kind: Config",
      "clusters:",
      "  - name: c",
      "    cluster:",
      `      server: ${server}`,
      "contexts:",
      "  - name: c",
      "    context:",
      "      cluster: c",
      "      user: u",
      "current-context: c",
      "users:",
      "  - name: u",
      "    user:",
      ...userLines,
      "",
    ].join("\n"),
  );
  return { path, directory };
}

/** Response-body bytes the fake core received for request `id`. */
function bodyBytesFor(core: FakeCore, id: number): number {
  let bytes = 0;
  for (const entry of core.received) {
    if (!entry.binary) continue;
    const decoded = decodeBodyFrame(entry.binary);
    if (decoded?.requestId === id) bytes += decoded.payload.byteLength;
  }
  return bytes;
}

/** Control message kinds the fake core received for `id`, from index `from` of `received` on. */
function controlFor(core: FakeCore, id: number, from = 0): string[] {
  const kinds: string[] = [];
  for (const entry of core.received.slice(from)) {
    const message = entry.control;
    if (message && "id" in message && message.id === id) kinds.push(message.t);
  }
  return kinds;
}

test("an open watch whose response is flowing does not make the sink BUSY; a request still waiting for its headers does", async () => {
  // The watch: headers and one event, then the body stays open, exactly like
  // `?watch=true` against a real apiserver between two events. The list is
  // held back — no headers — until the test releases it, which is the window
  // in which it is a queued user request.
  let releaseList: (() => void) | undefined;
  const api = await fakeApiserver((req, res) => {
    if (req.url?.includes("watch=true")) {
      res.writeHead(200, { "content-type": "application/json" });
      res.write(`${JSON.stringify({ type: "ADDED", object: { kind: "Pod" } })}\n`);
      return;
    }
    releaseList = () => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ kind: "PodList", items: [] }));
    };
  });
  const kc = await kubeconfigFor(api.url, ["      token: t"]);
  const h = await harness({ kubeconfig: kc.path });
  try {
    await until("the collector has started", () => h.starts === 1);
    const sink = h.sink!;
    assert.equal(sink.busy, false);

    h.core.send({ t: "req", id: 1, method: "GET", path: "/api/v1/pods", query: "watch=true", headers: {}, hasBody: false });
    await until("the watch's first event reached the control plane", () => bodyBytesFor(h.core, 1) > 0);
    assert.deepEqual(controlFor(h.core, 1), ["res"], "headers went out, `end` did not — the watch is open");
    await settle();
    assert.equal(h.client.inFlightCount, 1, "the watch is still a request the agent holds");
    assert.equal(sink.busy, false, "a response that is already flowing is not a queued request");

    // A short list arrives while the watch is open. Until its headers come
    // back it IS waiting in the queue, and K5 gives it priority.
    h.core.send({ t: "req", id: 2, method: "GET", path: "/api/v1/pods", headers: {}, hasBody: false });
    await until("the apiserver holds the list", () => releaseList !== undefined);
    assert.equal(h.client.inFlightCount, 2);
    assert.equal(sink.busy, true, "a request waiting for its response makes the sink busy");

    releaseList!();
    await until("the list request ended", () => controlFor(h.core, 2).includes("end"));
    await settle();
    assert.equal(h.client.inFlightCount, 1);
    assert.equal(sink.busy, false);

    // Only the control plane can release the watch — the agent has no timeout
    // of its own on a request (headersTimeout/bodyTimeout are 0 for EVERY
    // request, not only for watches).
    h.core.send({ t: "cancel", id: 1 });
    await until("the watch is gone", () => h.client.inFlightCount === 0);
    assert.equal(sink.busy, false);
    await until("the apiserver saw the watch socket close", () => api.closed >= 2);
  } finally {
    await h.close();
    await api.close();
    await rm(kc.directory, { recursive: true, force: true });
  }
});

test("credit starvation holds a request in flight with no agent-side bound, without making the sink busy; a disconnect (not a timer) releases it and wakes `credit.wait`", async () => {
  // Twice the response window, and the body never ends: the agent sends the
  // window's worth, then waits for a `credit` this control plane never sends.
  const api = await fakeApiserver((_req, res) => {
    res.writeHead(200, { "content-type": "application/octet-stream" });
    res.write(Buffer.alloc(RESPONSE_CREDIT_WINDOW_BYTES * 2, 0x61));
  });
  const kc = await kubeconfigFor(api.url, ["      token: t"]);
  const h = await harness({ kubeconfig: kc.path });
  try {
    await until("the collector has started", () => h.starts === 1);
    const sink = h.sink!;

    h.core.send({ t: "req", id: 3, method: "GET", path: "/api/v1/configmaps", headers: {}, hasBody: false });
    await until("the window was used up", () => bodyBytesFor(h.core, 3) >= RESPONSE_CREDIT_WINDOW_BYTES);
    const before = bodyBytesFor(h.core, 3);
    await settle();
    assert.equal(bodyBytesFor(h.core, 3), before, "no byte past the window without credit");
    assert.equal(h.client.inFlightCount, 1);
    // `res` went out before the window ran dry: the request is a stalled
    // response, not a queued one, so it does not hold the sample frames back.
    assert.equal(sink.busy, false, "a response stalled on credit is not a queued request");

    // A disconnect clears the map AND aborts the handler: the apiserver socket
    // closing is the proof that `credit.wait(signal)` returned on abort rather
    // than hanging with the entry merely removed from the map.
    h.core.drop();
    await until("the map is empty", () => h.client.inFlightCount === 0);
    await until("the apiserver saw the request socket close", () => api.closed >= 1);
  } finally {
    await h.close();
    await api.close();
    await rm(kc.directory, { recursive: true, force: true });
  }
});

/**
 * The session's `hello` is in: the /version read it carries has resolved its
 * credential (`readKubernetesVersion` awaits `authHeaders()` and swallows the
 * request's own failure, so this holds against an unreachable apiserver too)
 * and `CredentialCache` has dropped the in-flight run, so the next
 * `authHeaders()` starts a run of its own rather than joining that one.
 *
 * "The plugin's run is over" (`s` count equals `e` count) is not enough for
 * this: the plugin writes `e` before it prints its credential and exits, and
 * `CredentialCache` clears its in-flight promise only once the process has
 * gone. A call landing in that gap joins the finishing run (fast, past the
 * marker check) and never parks. Measured once in a full-suite run: "timed
 * out waiting until stream 1 is parked".
 */
function helloSent(core: FakeCore): boolean {
  return core.received.some((r) => r.control?.t === "hello");
}

test("a request of the PREVIOUS session does not erase the next session's request that reuses its id (core restarts ids at 1 per session)", async () => {
  // A credential plugin that is slow on demand: its token is always already
  // expired, so EVERY request re-runs it, and while the marker file exists it
  // parks until the test removes the marker (no fixed sleep: a clock-bound park
  // lets a loaded machine outrun the window this test needs). `authHeaders()`
  // is the one await in `#handleRequest` that an abort cannot interrupt — so a
  // handler parked in it outlives the session.
  // Every run is recorded — `s` on entry, `e` on exit, and `w`/`W` around the
  // park — so the test waits on what the plugin did, never on a clock.
  const directory = await mkdtemp(join(tmpdir(), "yeke-agent-plugin-"));
  const marker = join(directory, "slow");
  const runs = join(directory, "runs");
  const plugin = join(directory, "plugin.sh");
  await writeFile(runs, "");
  await writeFile(
    plugin,
    [
      "#!/bin/sh",
      `printf s >> "${runs}"`,
      `if [ -f "${marker}" ]; then printf w >> "${runs}"; while [ -f "${marker}" ]; do sleep 0.05; done; printf W >> "${runs}"; fi`,
      `printf e >> "${runs}"`,
      `printf '%s' '{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"token":"t","expirationTimestamp":"2000-01-01T00:00:00Z"}}'`,
      "",
    ].join("\n"),
    { mode: 0o755 },
  );
  // The agent reads /version on every connection, through the same plugin, and
  // `CredentialCache` lets concurrent callers JOIN a run in progress. A request
  // sent while that run is still going would join it — past the marker check,
  // so fast — and be over (ECONNREFUSED) before a poll could see it in flight.
  // So the start waits for `hello`, not for the run's `e` (see `helloSent`).
  const count = (mark: string): number => readFileSync(runs, "utf8").split(mark).length - 1;
  const pluginIdle = (): boolean => count("s") > 0 && count("s") === count("e");
  /** The slow run is asleep: session 1's handler is parked in `authHeaders()`. */
  const parked = (): boolean => count("w") > count("W");
  // The apiserver stays unreachable: an `err` on the wire is an answer too,
  // and an answer is what this test asks for.
  const kc = await kubeconfigFor("https://127.0.0.1:1", [
    "      exec:",
    "        apiVersion: client.authentication.k8s.io/v1",
    `        command: ${plugin}`,
    "        interactiveMode: Never",
  ]);
  const h = await harness({ kubeconfig: kc.path });
  try {
    await until("the collector has started", () => h.starts === 1);
    await until("the startup /version read's credential is settled", () => helloSent(h.core));

    // Session 1, request 1: parked inside the slow plugin.
    await writeFile(marker, "");
    h.core.send({ t: "req", id: 1, method: "GET", path: "/api/v1/pods", headers: {}, hasBody: false });
    await until("request 1 is in flight", () => h.client.inFlightCount === 1);
    await until("request 1 is parked in the slow plugin", parked);

    // The session drops. Its end aborts the handler's record, but the handler
    // cannot see the abort until the plugin returns.
    h.core.drop();
    await until("the agent reconnected", () => h.core.sessions === 2 && h.sink!.ready);

    // Session 2 allocates from 1 again (`RequestIdAllocator` is per session in
    // core) — a PATCH with a body, its `reqend` not sent yet.
    h.core.send({ t: "req", id: 1, method: "PATCH", path: "/api/v1/namespaces/default/configmaps/x", headers: {}, hasBody: true });
    await until("session 2's request 1 is in flight", () => h.client.inFlightCount === 1);
    // The collision this test is about needs the stale handler to be still
    // parked HERE. If the machine was so slow that it already woke up, its
    // `finally` ran before the id was reused and the test would prove nothing
    // — so that is a failure, not a pass.
    // The marker is still there, so parking holds for as long as it takes.
    assert.equal(parked(), true, "session 1's handler must still be parked when session 2 reuses id 1");

    // Release the park only now. Every run that started while the marker
    // existed (session 1's, and session 2's /version read, whether it joined
    // that run or opened its own) ends when the marker goes.
    await rm(marker);
    // Wait for those runs to END, then give the stale handler its turns to
    // reach `finally`. Measured only once the stale `finally` has had its
    // chance, not after a fixed sleep that a loaded machine could outrun.
    await until("session 1's plugin run is over", () => count("W") >= 1 && pluginIdle());
    await settle();
    const countAfterStaleFinally = h.client.inFlightCount;

    // Now session 2 finishes its body. If its buffer survived, the request is
    // applied and SOME answer (`res` or `err`) comes back for id 1.
    //
    // The window starts HERE, after the stale `finally` had its time: everything
    // the agent sends for id 1 from now on can only be session 2's answer.
    // Session 1's handler cannot contribute to it — it was aborted, so its
    // `catch` skips `#fail`, `end` is guarded by `!abort.signal.aborted`, and
    // `res` is never reached because `request()` rejects on the aborted signal.
    const mark = h.core.received.length;
    h.core.send({ t: "reqend", id: 1 });
    let answered = false;
    try {
      await until("session 2's request 1 got an answer", () =>
        h.core.received.slice(mark).some((r) => {
          const m = r.control;
          return m !== undefined && "id" in m && m.id === 1 && (m.t === "res" || m.t === "err");
        }),
      );
      answered = true;
    } catch {
      answered = false;
    }

    assert.deepEqual(
      { countAfterStaleFinally, answered },
      { countAfterStaleFinally: 1, answered: true },
      "the previous session's late `finally` deleted the new session's `#inFlight` entry and body buffer",
    );
  } finally {
    await h.close();
    await rm(kc.directory, { recursive: true, force: true });
    await rm(directory, { recursive: true, force: true });
  }
});

// ─── Streams (`stropen`) across sessions and cancellations ───────────────────

/**
 * An apiserver end for exec streams that answers the WebSocket upgrade itself,
 * on the raw socket, and then never says another word.
 *
 * Not a `ws` server, on purpose: `ws` answers the agent's close frame at once,
 * and the stream tests below need to choose WHEN an upstream close lands. Here
 * nothing reaches the agent until the test ends a socket (`sockets[i]`).
 */
interface FakeStreamApiserver {
  readonly url: string;
  /** Upgrade requests seen, as `path?query`, in arrival order. */
  readonly upgrades: string[];
  /** The upgraded sockets, in the same order. */
  readonly sockets: Duplex[];
  /** How many upgraded sockets have closed. */
  readonly socketsClosed: number;
  /**
   * Per socket (same order): the agent ended its side. `ws` does that from
   * the very handler that processed the frame before it (the peer's close
   * frame, or a protocol error), so it is the apiserver's view of "the agent
   * has handled everything written before".
   */
  readonly ended: readonly boolean[];
  /** Per socket (same order): every byte the agent wrote after the upgrade request. */
  readonly received: readonly Buffer[];
  close(): Promise<void>;
}

/** `holdUpgrade`: the apiserver reads the upgrade request and never answers it, so the agent's upstream stays CONNECTING. */
async function fakeStreamApiserver(options: { readonly holdUpgrade?: boolean } = {}): Promise<FakeStreamApiserver> {
  const upgrades: string[] = [];
  const sockets: Duplex[] = [];
  const ended: boolean[] = [];
  const received: Buffer[] = [];
  let socketsClosed = 0;
  const server = createHttpServer((req, res) => {
    // The agent reads /version on every `open`; answer it so the line is quiet.
    if (req.url === "/version") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ gitVersion: "v1.31.0" }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  server.on("upgrade", (req: IncomingMessage, socket: Duplex) => {
    upgrades.push(req.url ?? "");
    const index = sockets.push(socket) - 1;
    ended.push(false);
    received.push(Buffer.alloc(0));
    socket.on("end", () => {
      ended[index] = true;
    });
    socket.on("data", (chunk: Buffer) => {
      received[index] = Buffer.concat([received[index]!, chunk]);
    });
    socket.on("error", () => {});
    socket.on("close", () => {
      socketsClosed += 1;
    });
    if (options.holdUpgrade) return;
    const accept = createHash("sha1")
      .update(`${String(req.headers["sec-websocket-key"])}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    // The first offered subprotocol, as a real apiserver picks `v5.channel.k8s.io`.
    const protocol = String(req.headers["sec-websocket-protocol"] ?? "").split(",")[0]!.trim();
    socket.write(
      [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        `Sec-WebSocket-Accept: ${accept}`,
        `Sec-WebSocket-Protocol: ${protocol}`,
        "",
        "",
      ].join("\r\n"),
    );
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    upgrades,
    sockets,
    ended,
    received,
    get socketsClosed() {
      return socketsClosed;
    },
    close: () =>
      new Promise<void>((resolve) => {
        for (const socket of sockets) socket.destroy();
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

/**
 * A credential plugin the TEST holds: every run re-executes it (its token is
 * always expired), and a run that starts while `marker` exists waits until the
 * test removes it. `runs` records `s`/`e` on entry and exit and `w`/`W` around
 * the wait, so a test waits on what the plugin did, not on a clock.
 *
 * Gated like the request test above, not a fixed sleep: a clock-bound park
 * lets a loaded machine that needs longer for "drop, reconnect, collide" wake
 * the handler too early. The park lasts exactly until the test has built the
 * collision and removes the marker.
 *
 * `failAfterGate`: a run that waited at the gate then exits 1 instead of
 * printing a credential, so the caller's `authHeaders()` REJECTS after the
 * test released it.
 *
 * `gateFromRun`: only the run with this ordinal (1-based) and later ones look
 * at the marker; earlier runs pass straight through. For a test that must
 * close the gate BEFORE the agent connects: `resolveKubeTarget` itself runs
 * the plugin once (`resolveKubeconfig`'s initial credential), and that run has to
 * get through for `start()` to return at all — the run to hold is the next
 * one, the `open` handler's /version read.
 */
async function slowPlugin(
  options: { readonly failAfterGate?: boolean; readonly gateFromRun?: number } = {},
): Promise<{
  readonly directory: string;
  readonly marker: string;
  readonly userLines: readonly string[];
  count(mark: string): number;
  /** At least one run happened and none is in progress. */
  idle(): boolean;
  /** A run is held at the gate: whoever called `authHeaders()` is parked in it. */
  parked(): boolean;
}> {
  const directory = await mkdtemp(join(tmpdir(), "yeke-agent-plugin-"));
  const marker = join(directory, "slow");
  const runs = join(directory, "runs");
  const plugin = join(directory, "plugin.sh");
  await writeFile(runs, "");
  await writeFile(
    plugin,
    [
      "#!/bin/sh",
      `printf s >> "${runs}"`,
      // The run's own ordinal, counted after its `s` was written.
      `n=$(( $(tr -cd s < "${runs}" | wc -c) ))`,
      `if [ -f "${marker}" ] && [ "$n" -ge ${options.gateFromRun ?? 1} ]; then printf w >> "${runs}"; while [ -f "${marker}" ]; do sleep 0.05; done; printf W >> "${runs}";${
        options.failAfterGate ? ` printf e >> "${runs}"; echo "plugin refused" >&2; exit 1;` : ""
      } fi`,
      `printf e >> "${runs}"`,
      `printf '%s' '{"apiVersion":"client.authentication.k8s.io/v1","kind":"ExecCredential","status":{"token":"t","expirationTimestamp":"2000-01-01T00:00:00Z"}}'`,
      "",
    ].join("\n"),
    { mode: 0o755 },
  );
  const count = (mark: string): number => readFileSync(runs, "utf8").split(mark).length - 1;
  return {
    directory,
    marker,
    userLines: [
      "      exec:",
      "        apiVersion: client.authentication.k8s.io/v1",
      `        command: ${plugin}`,
      "        interactiveMode: Never",
    ],
    count,
    idle: () => count("s") > 0 && count("s") === count("e"),
    parked: () => count("w") > count("W"),
  };
}

const EXEC_PATH = "/api/v1/namespaces/default/pods/x/exec";
const EXEC_PROTOCOLS = ["v5.channel.k8s.io"];

test("a stream the PREVIOUS session asked for, still resolving its credentials when the session drops, never reaches the apiserver and writes nothing to the next session", async () => {
  // `authHeaders()` is the one await in `#openStream` an abort cannot
  // interrupt (an exec plugin runs to completion), so a `stropen` parked in it
  // outlives its session. Measured before the fix: it then opened the exec pty
  // on the apiserver, put the stream into the NEXT session's map and sent that
  // session `strok` for an id it had never allocated.
  const plugin = await slowPlugin();
  const api = await fakeStreamApiserver();
  const kc = await kubeconfigFor(api.url, plugin.userLines);
  const h = await harness({ kubeconfig: kc.path });
  try {
    await until("the collector has started", () => h.starts === 1);
    await until("the startup /version read's credential is settled", () => helloSent(h.core));

    // Session 1, stream 1: held at the plugin's gate.
    await writeFile(plugin.marker, "");
    h.core.send({ t: "stropen", id: 1, path: EXEC_PATH, query: "command=sh&stdin=true", protocols: EXEC_PROTOCOLS });
    await until("stream 1 is held at the plugin gate", plugin.parked);

    h.core.drop();
    await until("the agent reconnected", () => h.core.sessions === 2 && h.sink!.ready);
    const mark = h.core.received.length;
    // The collision is built (session 2 exists, the stale handler is held);
    // only now does the test let the plugin return. The gate makes "still
    // parked" a given, the assertion keeps it checked.
    assert.equal(plugin.parked(), true, "session 1's stream must still be parked when session 2 starts");
    await rm(plugin.marker);

    await until("session 1's plugin run is over", () => plugin.count("W") >= 1 && plugin.idle());
    // A barrier the stale handler cannot overtake: session 2's own stream 2
    // resolves its credentials AFTER the stale one did, so by the time its
    // `strok` is here, the stale handler has long had its turn to misbehave.
    h.core.send({ t: "stropen", id: 2, path: EXEC_PATH, query: "command=true", protocols: EXEC_PROTOCOLS });
    await until("session 2's own stream 2 is open", () => controlFor(h.core, 2, mark).includes("strok"));
    await settle();

    assert.deepEqual(
      {
        upgrades: [...api.upgrades],
        session2ForId1: controlFor(h.core, 1, mark),
        streamCount: h.client.streamCount,
      },
      {
        upgrades: [`${EXEC_PATH}?command=true`],
        session2ForId1: [],
        streamCount: 1,
      },
      "the previous session's stream opened upstream and/or wrote to the next session",
    );
    h.core.send({ t: "strclose", id: 2 });
    await until("stream 2 is closed", () => h.client.streamCount === 0);
  } finally {
    // Release a run still held at the gate, or its process outlives the test.
    await rm(plugin.marker, { force: true });
    await h.close();
    await api.close();
    await rm(kc.directory, { recursive: true, force: true });
    await rm(plugin.directory, { recursive: true, force: true });
  }
});

test("a `hello` the PREVIOUS session was still building when it dropped is never sent on the next session", async () => {
  // The `open` handler awaits the apiserver's /version before it can build
  // `hello`, and that await outlives the session when the credential plugin is
  // slow (or the apiserver does not answer). Measured before the fix: the
  // stale handler resumed after the reconnect and sent ITS `hello` — with ITS
  // CA roots and k8s version — on session 2's socket, so session 2 received
  // two `hello` messages and core processed both (version write, `coreCaRoots`,
  // a second `welcome`).
  const plugin = await slowPlugin({ gateFromRun: 2 });
  // A /version endpoint that counts the reads it ANSWERED: the barrier below
  // waits until the reads are over, not for a duration.
  let versionsAnswered = 0;
  const api = createHttpServer((req, res) => {
    res.on("finish", () => {
      if (req.url === "/version") versionsAnswered += 1;
    });
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ gitVersion: "v1.31.0" }));
  });
  await new Promise<void>((resolve) => api.listen(0, "127.0.0.1", resolve));
  const { port } = api.address() as AddressInfo;
  const kc = await kubeconfigFor(`http://127.0.0.1:${port}`, plugin.userLines);
  // The gate is closed BEFORE the agent connects: `start()`'s own credential
  // run (run 1) passes, session 1's startup /version read (run 2) parks in the
  // plugin, so its `hello` is not built yet.
  await writeFile(plugin.marker, "");
  let h: Harness | undefined;
  const hellos = (): number => h!.core.received.filter((r) => r.control?.t === "hello").length;
  try {
    // Inside the `try`: should `start()` itself not return, the `finally`
    // still removes the marker instead of leaving a plugin parked forever.
    const live = await harness({ kubeconfig: kc.path });
    h = live;
    await until("session 1's /version read is held at the plugin gate", plugin.parked);
    assert.equal(hellos(), 0, "session 1 sent `hello` before its /version read was released");

    live.core.drop();
    await until("the agent reconnected", () => live.core.sessions === 2);
    // Session 1's handler must still be parked when session 2 exists, or the
    // test would prove nothing. Session 2's own read parks too (a run of its
    // own, or it joined session 1's — `CredentialCache` allows either).
    assert.equal(plugin.parked(), true, "session 1's /version read must still be parked when session 2 starts");
    await rm(plugin.marker);

    // The barrier: session 2's /version read has been answered and the
    // plugin is idle, so both handlers have had their turn to send — then
    // `settle()` gives the stale one room to do the wrong thing.
    //
    // Session 2's read only, since 12.10.2026 (D2): the stale handler's read
    // is now abandoned the moment session 1 ends (`#readVersionFor`), so it
    // never reaches the apiserver, and waiting for TWO answered reads (the
    // barrier as first written) would wait for something that by design no
    // longer happens. The stale handler still resumes — on the drop, instead
    // of after the plugin — and still finds its session over; the assertion
    // below is unchanged.
    await until("session 2's /version read was answered", () => versionsAnswered >= 1 && plugin.idle());
    await until("session 2's own `hello` arrived", () => hellos() >= 1);
    await settle();

    assert.equal(hellos(), 1, `session 2 received ${hellos()} hello messages`);
  } finally {
    // Release a run still held at the gate, or its process outlives the test.
    await rm(plugin.marker, { force: true });
    await h?.close();
    await new Promise<void>((resolve) => {
      api.closeAllConnections();
      api.close(() => resolve());
    });
    await rm(kc.directory, { recursive: true, force: true });
    await rm(plugin.directory, { recursive: true, force: true });
  }
});

for (const kind of ["cancel", "strclose"] as const) {
  test(`a \`${kind}\` that arrives while a stream is still resolving its credentials stops it from ever opening upstream`, async () => {
    // The control plane forgets the id the moment it sends `${kind}`. Before
    // the fix the agent had nothing to find in `#streams` yet (the stream did
    // not exist), so it did nothing, and once the plugin returned it opened
    // the exec pty anyway and sent `strok` for a forgotten id.
    const plugin = await slowPlugin();
    const api = await fakeStreamApiserver();
    const kc = await kubeconfigFor(api.url, plugin.userLines);
    const h = await harness({ kubeconfig: kc.path });
    try {
      await until("the collector has started", () => h.starts === 1);
      await until("the startup /version read's credential is settled", () => helloSent(h.core));
      const mark = h.core.received.length;

      await writeFile(plugin.marker, "");
      h.core.send({ t: "stropen", id: 1, path: EXEC_PATH, query: "command=sh&stdin=true", protocols: EXEC_PROTOCOLS });
      await until("stream 1 is held at the plugin gate", plugin.parked);

      h.core.send(kind === "cancel" ? { t: "cancel", id: 1 } : { t: "strclose", id: 1, code: 1000 });
      // Messages on one socket are handled in order: once the `pong` is back,
      // the agent has handled the `${kind}` too.
      h.core.send({ t: "ping", ts: 7 });
      await until("the agent answered the ping", () =>
        h.core.received.slice(mark).some((r) => r.control?.t === "pong"),
      );
      assert.equal(plugin.parked(), true, `stream 1 must still be parked when \`${kind}\` is handled`);
      await rm(plugin.marker);

      await until("the plugin run is over", () => plugin.count("W") >= 1 && plugin.idle());
      // Same barrier as above: stream 2 resolves its credentials after stream 1 did.
      h.core.send({ t: "stropen", id: 2, path: EXEC_PATH, query: "command=true", protocols: EXEC_PROTOCOLS });
      await until("stream 2 is open", () => controlFor(h.core, 2, mark).includes("strok"));
      await settle();

      assert.deepEqual(
        {
          upgrades: [...api.upgrades],
          forId1: controlFor(h.core, 1, mark),
          streamCount: h.client.streamCount,
        },
        {
          upgrades: [`${EXEC_PATH}?command=true`],
          forId1: [],
          streamCount: 1,
        },
        `a stream \`${kind}\`led while resolving its credentials was opened anyway`,
      );
      h.core.send({ t: "strclose", id: 2 });
      await until("stream 2 is closed", () => h.client.streamCount === 0);
    } finally {
      // Release a run still held at the gate, or its process outlives the test.
      await rm(plugin.marker, { force: true });
      await h.close();
      await api.close();
      await rm(kc.directory, { recursive: true, force: true });
      await rm(plugin.directory, { recursive: true, force: true });
    }
  });
}

test("a stream whose credential plugin FAILS after a `cancel` sends no `err` for the id the control plane has forgotten", async () => {
  // This is the one path that reaches the `catch` in `#openStream` with the
  // record already stopped: `authHeaders()` REJECTS after the `cancel` (the
  // plugin fails or times out). Measured with the `catch`'s own abort check
  // removed (before 12.10.2026 it had one; now `record.fail` writes nothing
  // for a stopped record): `err` (AUTH_PLUGIN_FAILED) went out for id 1 on the
  // open session, to a control plane that had already dropped the id.
  const plugin = await slowPlugin({ failAfterGate: true });
  const api = await fakeStreamApiserver();
  const kc = await kubeconfigFor(api.url, plugin.userLines);
  const h = await harness({ kubeconfig: kc.path });
  try {
    await until("the collector has started", () => h.starts === 1);
    await until("the startup /version read's credential is settled", () => helloSent(h.core));
    const mark = h.core.received.length;

    await writeFile(plugin.marker, "");
    h.core.send({ t: "stropen", id: 1, path: EXEC_PATH, query: "command=sh&stdin=true", protocols: EXEC_PROTOCOLS });
    await until("stream 1 is held at the plugin gate", plugin.parked);
    h.core.send({ t: "cancel", id: 1 });
    h.core.send({ t: "ping", ts: 7 });
    await until("the agent answered the ping", () =>
      h.core.received.slice(mark).some((r) => r.control?.t === "pong"),
    );
    assert.equal(plugin.parked(), true, "stream 1 must still be parked when `cancel` is handled");
    await rm(plugin.marker);

    // Barrier: stream 2 either joins the failing run (then it gets `err`
    // itself) or starts a fresh one after the failing run settled; both ways
    // its answer comes after stream 1's rejection was handled.
    await until("the failing run is over", () => plugin.count("W") >= 1 && plugin.idle());
    h.core.send({ t: "stropen", id: 2, path: EXEC_PATH, query: "command=true", protocols: EXEC_PROTOCOLS });
    await until("stream 2 got an answer", () => {
      const kinds = controlFor(h.core, 2, mark);
      return kinds.includes("strok") || kinds.includes("err");
    });
    await settle();

    assert.deepEqual(
      { forId1: controlFor(h.core, 1, mark), upgradesForId1: api.upgrades.filter((u) => u.includes("command=sh")) },
      { forId1: [], upgradesForId1: [] },
      "a cancelled stream whose credential failed afterwards still answered with `err`",
    );
  } finally {
    // Release a run still held at the gate, or its process outlives the test.
    await rm(plugin.marker, { force: true });
    await h.close();
    await api.close();
    await rm(kc.directory, { recursive: true, force: true });
    await rm(plugin.directory, { recursive: true, force: true });
  }
});

test("the late upstream close of a stream the PREVIOUS session left behind neither removes nor speaks for the next session's stream with the same id", async () => {
  // The session's end closes the stream when the session drops, but the
  // upstream close completes only when the apiserver answers — here, when the
  // test says so. Before the fix the stale `onClose` then deleted `#streams` by id
  // (taking session 2's stream 1 with it) and sent `strclose` for id 1 on the
  // socket of the moment: session 2's.
  const api = await fakeStreamApiserver();
  const kc = await kubeconfigFor(api.url, ["      token: t"]);
  const h = await harness({ kubeconfig: kc.path });
  try {
    await until("the collector has started", () => h.starts === 1);

    h.core.send({ t: "stropen", id: 1, path: EXEC_PATH, query: "command=sh&stdin=true", protocols: EXEC_PROTOCOLS });
    await until("session 1's stream 1 is open", () => controlFor(h.core, 1).includes("strok"));
    assert.equal(h.client.streamCount, 1);

    h.core.drop();
    await until("the agent reconnected", () => h.core.sessions === 2 && h.sink!.ready);
    assert.equal(h.client.streamCount, 0, "the disconnect released session 1's stream");
    assert.equal(api.socketsClosed, 0, "the apiserver has not answered the close yet");
    const mark = h.core.received.length;

    // Session 2 allocates from 1 again.
    h.core.send({ t: "stropen", id: 1, path: EXEC_PATH, query: "command=bash&stdin=true", protocols: EXEC_PROTOCOLS });
    await until("session 2's stream 1 is open", () => controlFor(h.core, 1, mark).includes("strok"));
    assert.equal(h.client.streamCount, 1);
    assert.equal(api.upgrades.length, 2);

    // NOW session 1's upstream close lands.
    api.sockets[0]!.destroy();
    await until("the apiserver side of session 1's stream is closed", () => api.socketsClosed >= 1);
    await settle();

    assert.deepEqual(
      { streamCount: h.client.streamCount, session2ForId1: controlFor(h.core, 1, mark) },
      { streamCount: 1, session2ForId1: ["strok"] },
      "the previous session's late onClose removed or spoke for the next session's stream 1",
    );
  } finally {
    await h.close();
    await api.close();
    await rm(kc.directory, { recursive: true, force: true });
  }
});

/**
 * One server-to-client WebSocket frame: FIN set, payload under 126 bytes.
 * `masked` breaks the protocol on purpose — a client must reject a masked
 * frame from the server (RFC 6455 §5.1) and `ws` does, with an error.
 */
function serverFrame(opcode: number, payload: Buffer, masked = false): Buffer {
  assert.ok(payload.byteLength < 126);
  if (!masked) return Buffer.concat([Buffer.from([0x80 | opcode, payload.byteLength]), payload]);
  const key = Buffer.from([0x11, 0x22, 0x33, 0x44]);
  const body = Buffer.from(payload.map((byte, index) => byte ^ key[index % 4]!));
  return Buffer.concat([Buffer.from([0x80 | opcode, 0x80 | payload.byteLength]), key, body]);
}

/** Response/stream body frames the fake core received for `id`, as hex, from index `from` of `received` on. */
function bodyFramesFor(core: FakeCore, id: number, from = 0): string[] {
  const frames: string[] = [];
  for (const entry of core.received.slice(from)) {
    if (!entry.binary) continue;
    const decoded = decodeBodyFrame(entry.binary);
    if (decoded?.requestId === id) frames.push(Buffer.from(decoded.payload).toString("hex"));
  }
  return frames;
}

/** k8s channel 1 (stdout) carrying "OLD" / "NEW". */
const STALE_STDOUT = Buffer.from([0x01, 0x4f, 0x4c, 0x44]);
const FRESH_STDOUT = Buffer.from([0x01, 0x4e, 0x45, 0x57]);

/**
 * The setup the late-callback tests share: session 1's stream 1 is open, the
 * session drops (its end closes the stream, the fake apiserver never answers
 * the close), and session 2 opens its own stream 1. Returns the index of
 * `core.received` where session 2's stream starts.
 */
async function staleAndFreshStream1(h: Harness, api: FakeStreamApiserver): Promise<number> {
  await until("the collector has started", () => h.starts === 1);
  h.core.send({ t: "stropen", id: 1, path: EXEC_PATH, query: "command=sh&stdin=true", protocols: EXEC_PROTOCOLS });
  await until("session 1's stream 1 is open", () => controlFor(h.core, 1).includes("strok"));
  h.core.drop();
  await until("the agent reconnected", () => h.core.sessions === 2 && h.sink!.ready);
  assert.equal(h.client.streamCount, 0, "the disconnect released session 1's stream");
  assert.equal(api.socketsClosed, 0, "the apiserver has not answered the close yet");
  const mark = h.core.received.length;
  h.core.send({ t: "stropen", id: 1, path: EXEC_PATH, query: "command=bash&stdin=true", protocols: EXEC_PROTOCOLS });
  await until("session 2's stream 1 is open", () => controlFor(h.core, 1, mark).includes("strok"));
  assert.equal(api.upgrades.length, 2);
  return mark;
}

/** Session 2's stream 1 still carries its OWN output to session 2 (a positive check after the negative ones). */
async function freshStreamStillFlows(h: Harness, api: FakeStreamApiserver, mark: number): Promise<void> {
  api.sockets[1]!.write(serverFrame(0x2, FRESH_STDOUT));
  await until("session 2's stream 1 delivered its own output", () =>
    bodyFramesFor(h.core, 1, mark).includes(FRESH_STDOUT.toString("hex")),
  );
}

test("a late data frame on the PREVIOUS session's stream is not written to the next session's stream with the same id", async () => {
  // Session 1's end closed its stream, but until the apiserver answers the
  // close, frames it already had in flight still arrive and `onFrame` runs
  // (`UpstreamStream.close()` does not stop reading). Measured on the base
  // before the session binding: the stale frame went to the socket of the
  // moment, i.e. into session 2's stream 1.
  //
  // `onOpen` cannot fire late (a stream the session's end finds still
  // CONNECTING is terminated, so it never opens), and a late `onStdinDelivered` would need a
  // write the kernel holds back until after the drop, which this test cannot
  // arrange; `onFrame` is the late hook that can be driven deterministically.
  const api = await fakeStreamApiserver();
  const kc = await kubeconfigFor(api.url, ["      token: t"]);
  const h = await harness({ kubeconfig: kc.path });
  try {
    const mark = await staleAndFreshStream1(h, api);

    // The stale frame, then the apiserver's answer to the close: `ws` reads
    // them in order and ends its socket from the close handler, so `ended[0]`
    // means the stale frame's `onFrame` has run.
    api.sockets[0]!.write(
      Buffer.concat([serverFrame(0x2, STALE_STDOUT), serverFrame(0x8, Buffer.from([0x03, 0xe8]))]),
    );
    await until("the agent handled session 1's late frame and close", () => api.ended[0] === true);
    await settle();
    await freshStreamStillFlows(h, api, mark);

    assert.deepEqual(
      {
        session2BodiesForId1: bodyFramesFor(h.core, 1, mark),
        session2ForId1: controlFor(h.core, 1, mark),
        streamCount: h.client.streamCount,
      },
      {
        session2BodiesForId1: [FRESH_STDOUT.toString("hex")],
        session2ForId1: ["strok"],
        streamCount: 1,
      },
      "the previous session's late frame reached the next session's stream 1",
    );
  } finally {
    await h.close();
    await api.close();
    await rm(kc.directory, { recursive: true, force: true });
  }
});

test("a late upstream ERROR on the PREVIOUS session's stream neither sends `err` to the next session nor removes its stream with the same id", async () => {
  // A masked server frame is a protocol error: `ws` emits 'error' on the
  // closing stream, `UpstreamStream` fails it and `onError` runs — after the
  // next session already opened stream 1.
  const api = await fakeStreamApiserver();
  const kc = await kubeconfigFor(api.url, ["      token: t"]);
  const h = await harness({ kubeconfig: kc.path });
  try {
    const mark = await staleAndFreshStream1(h, api);

    api.sockets[0]!.write(serverFrame(0x2, STALE_STDOUT, true));
    // `ws`'s receiver-error handler ends the socket (`close()` while CLOSING)
    // and emits 'error' in the same synchronous call, and `UpstreamStream`
    // runs `onError` from that 'error': the apiserver seeing the end means
    // `onError` has run.
    await until("the agent failed session 1's stream", () => api.ended[0] === true);
    await settle();
    await freshStreamStillFlows(h, api, mark);

    assert.deepEqual(
      { session2ForId1: controlFor(h.core, 1, mark), streamCount: h.client.streamCount },
      { session2ForId1: ["strok"], streamCount: 1 },
      "the previous session's late onError spoke for, or removed, the next session's stream 1",
    );
  } finally {
    await h.close();
    await api.close();
    await rm(kc.directory, { recursive: true, force: true });
  }
});

// Not tested HERE, on purpose: a stale record releasing an id only while it
// still holds it. End to end the harm needs the stale handler to release
// while the id's next owner is still waiting in `authHeaders()` on a SEPARATE
// run, and with `CredentialCache` that cannot happen (a call made while a run
// is in flight joins it, and both resume in the same microtask flush). Since
// 12.10.2026 a stale record also lives in its OWN session, which cannot hold
// the next session's records at all. The identity rule itself is measured
// without a network, in `session.test.ts` ("release: only the record that
// holds the id can remove it").

test("a second `stropen` for an id that is still OPENING in the same session is ignored: one upstream, one `strok`", async () => {
  // The duplicate-id guard covers a stream still opening as well as an open
  // one (since 12.10.2026, `TunnelSession.claim`, and a request too). Before
  // `#openingStreams` was added to it, a duplicate arriving while the first is still in
  // `authHeaders()` passed the guard, overwrote the first's abort controller
  // and opened a second upstream for the same id — one of the two then
  // unaddressable.
  const plugin = await slowPlugin();
  const api = await fakeStreamApiserver();
  const kc = await kubeconfigFor(api.url, plugin.userLines);
  const h = await harness({ kubeconfig: kc.path });
  try {
    await until("the collector has started", () => h.starts === 1);
    await until("the startup /version read's credential is settled", () => helloSent(h.core));
    const mark = h.core.received.length;

    await writeFile(plugin.marker, "");
    h.core.send({ t: "stropen", id: 1, path: EXEC_PATH, query: "command=sh&stdin=true", protocols: EXEC_PROTOCOLS });
    await until("stream 1 is held at the plugin gate", plugin.parked);
    h.core.send({ t: "stropen", id: 1, path: EXEC_PATH, query: "command=second", protocols: EXEC_PROTOCOLS });
    // In-order handling on one socket: the `pong` proves the duplicate was handled.
    h.core.send({ t: "ping", ts: 7 });
    await until("the agent answered the ping", () =>
      h.core.received.slice(mark).some((r) => r.control?.t === "pong"),
    );
    assert.equal(plugin.parked(), true, "stream 1 must still be parked when the duplicate is handled");
    await rm(plugin.marker);

    await until("the plugin run is over", () => plugin.count("W") >= 1 && plugin.idle());
    // Same barrier as the stream tests above: stream 2 resolves its
    // credentials after stream 1 (and a duplicate, had it been taken) did.
    h.core.send({ t: "stropen", id: 2, path: EXEC_PATH, query: "command=true", protocols: EXEC_PROTOCOLS });
    await until("stream 2 is open", () => controlFor(h.core, 2, mark).includes("strok"));
    await settle();

    assert.deepEqual(
      {
        upgrades: [...api.upgrades],
        forId1: controlFor(h.core, 1, mark),
        streamCount: h.client.streamCount,
      },
      {
        upgrades: [`${EXEC_PATH}?command=sh&stdin=true`, `${EXEC_PATH}?command=true`],
        forId1: ["strok"],
        streamCount: 2,
      },
      "a duplicate `stropen` for an opening id was taken",
    );
  } finally {
    // Release a run still held at the gate, or its process outlives the test.
    await rm(plugin.marker, { force: true });
    await h.close();
    await api.close();
    await rm(kc.directory, { recursive: true, force: true });
    await rm(plugin.directory, { recursive: true, force: true });
  }
});

test("a reconnect restarts the dictionary, keeps counting seq, and counts the frame it lost", async () => {
  const h = await harness();
  try {
    await until("the collector has started", () => h.starts === 1);
    const sink = h.sink!;
    const pods = [podEntity("web-1"), podEntity("web-2")];

    sink.push(frameOf(pods, START_MS, "cpu.cores"));
    sink.push(frameOf(pods, START_MS + PERIOD_MS, "cpu.cores"));
    await until("the first frame arrived", () => h.core.samples().length === 1);

    // A third frame is now held, waiting for a partner that will never come.
    sink.push(frameOf(pods, START_MS + 2 * PERIOD_MS, "cpu.cores"));

    h.core.drop();
    await until("the socket is down", () => sink.ready === false);
    // While there is no wire, the sink refuses and the collector keeps its
    // frames in the ring.
    assert.equal(sink.push(frameOf(pods, START_MS + 3 * PERIOD_MS, "cpu.cores")), false);

    await until("the agent reconnected", () => h.core.sessions === 2 && sink.ready);
    // One collector for the life of the agent: the ring is the history, and a
    // reconnect must not throw it away.
    assert.equal(h.starts, 1);

    sink.push(frameOf(pods, START_MS + 4 * PERIOD_MS, "cpu.cores"));
    sink.push(frameOf(pods, START_MS + 5 * PERIOD_MS, "cpu.cores"));
    await until("the second frame arrived", () => h.core.samples().length === 2);

    const second = h.core.samples()[1]!;
    const decoded = decodeSampleFrame(second.message, second.payload);
    // The new session knows nothing, so the dictionary is sent in full again,
    // from alias 1.
    assert.deepEqual(
      decoded.entities.added.map((entry) => entry.name),
      ["web-1", "web-2"],
    );
    assert.deepEqual(decoded.entityIds, [1, 2]);
    assert.deepEqual(decoded.entities.removed, []);
    // `seq` is the agent's, not the session's: it keeps going up, so a receiver
    // can tell this reconnect from an agent restart.
    assert.equal(decoded.seq, 2);
    // And the frame that was waiting for a partner when the socket died is
    // reported as lost rather than quietly forgotten.
    assert.equal(decoded.dropped, 1);
  } finally {
    await h.close();
  }
});

test("a reconnect resumes the collector and drains what the outage produced", async () => {
  const h = await harness();
  const originalLog = console.log;
  const lines: string[] = [];
  console.log = (...args: unknown[]) => void lines.push(args.join(" "));
  try {
    await until("the collector has started", () => h.starts === 1);
    // Fourteen frames is seven minutes of a cluster nobody could see.
    h.queued = 14;

    h.core.drop();
    await until("the agent reconnected", () => h.core.sessions === 2);
    await until("the collector was resumed", () => h.flushes === 1);

    // Started once in the life of the pod; resumed on every reconnect, saying
    // how much history is on its way. Both lines matter to the operator, and
    // the absence of the second one is what made 09.09.2026 unreadable.
    assert.equal(h.starts, 1, "the reconnect rebuilt the collector and threw the ring away");
    assert.ok(
      lines.some((line) => line.includes("[metrics] collector resumed, 14 frames queued")),
      JSON.stringify(lines),
    );
  } finally {
    console.log = originalLog;
    await h.close();
  }
});

test("shutdown stops the collector", async () => {
  const h = await harness();
  try {
    await until("the collector has started", () => h.starts === 1);
    await h.client.stop();
    assert.equal(h.stops, 1, "the collector kept its watches and its timer after shutdown");
  } finally {
    await h.core.close();
  }
});

/**
 * NOT MEASURED, and named rather than left blank: calling `stop()` TWICE.
 *
 * The client already survives the second collector stop (the reference is
 * cleared), but `KubeTarget.close()` is not idempotent — undici's Agent throws
 * `UND_ERR_DESTROYED` on a second `close()`, which was measured here on
 * 09.09.2026 and is older than the collector. `index.ts` can reach it: SIGTERM
 * and SIGINT are two handlers on one shutdown. Fixing it is a change to the
 * shutdown path rather than to the sample path, so it is written down here
 * instead of being silently absorbed into this round.
 */

/**
 * ─── `YEKE_CORE_CA_FILE`: core signed by an organization's own CA ───────────
 *
 * Everything above connects to `fakeCore` over plain `ws://`; the tests below
 * are the one place in this repository that measures the combination the
 * architecture decision's corporate-CA design rests on —
 * `ca: [...defaultCoreCaCertificates(), ...bundle]` handed to `ws`, against a
 * REAL TLS handshake, on a control plane whose certificate chains through an
 * intermediate to a root Node does not carry by default. The baseline
 * measurement behind that decision (docs/architecture/2026-09-15-yeke-kurum-ca-guveni.md,
 * §8.3) only exercised `NODE_EXTRA_CA_CERTS`; this is the first measurement of
 * the `ws`-`ca`-option path itself.
 *
 * `secureFakeCore` is `fakeCore` with one difference: an `https.Server`
 * underneath the `WebSocketServer`, built with whatever certificate chain a
 * test hands it. `createChainTlsFixture` (`core-ca-fixture.ts`) is what
 * supplies a root → intermediate → leaf chain rather than the CA+leaf pair
 * `metrics/fixture.ts` builds for the collector — the point being measured
 * here is specifically that Node refuses to anchor trust on the intermediate
 * alone, and a leaf-only server could never exercise that.
 */

let cachedChainA: { fixture: ChainTlsFixture; directory: string } | undefined;
let cachedChainB: { fixture: ChainTlsFixture; directory: string } | undefined;

/** One root → intermediate → leaf chain, generated once and reused. */
async function chainA(): Promise<ChainTlsFixture> {
  if (cachedChainA) return cachedChainA.fixture;
  assert.ok(
    await opensslAvailable(),
    "NOT MEASURED: openssl is not on PATH, so the corporate-CA claims of the tunnel client were not " +
      "checked on this machine. Install openssl and run the gate again.",
  );
  const directory = await mkdtemp(join(tmpdir(), "yeke-agent-tunnel-ca-a-"));
  cachedChainA = { fixture: await createChainTlsFixture(directory, { commonName: "core-a" }), directory };
  return cachedChainA.fixture;
}

/** A SECOND, unrelated chain — for the "wrong root, then the right one" test. */
async function chainB(): Promise<ChainTlsFixture> {
  if (cachedChainB) return cachedChainB.fixture;
  const directory = await mkdtemp(join(tmpdir(), "yeke-agent-tunnel-ca-b-"));
  cachedChainB = { fixture: await createChainTlsFixture(directory, { commonName: "core-b" }), directory };
  return cachedChainB.fixture;
}

test.after(async () => {
  if (cachedChainA) await rm(cachedChainA.directory, { recursive: true, force: true });
  if (cachedChainB) await rm(cachedChainB.directory, { recursive: true, force: true });
});

/**
 * `fakeCore`, TLS-wrapped: identical wire behaviour (same `welcome`, same
 * message recording in arrival order), but the transport is a real
 * `https.Server` presenting whatever chain the test supplies, so a client
 * with the wrong (or no) trust anchor genuinely fails the handshake rather
 * than a mock pretending it would have.
 */
async function secureFakeCore(options: {
  readonly cert: Buffer;
  readonly key: Buffer;
  readonly protocol: number | undefined;
}): Promise<FakeCore> {
  const received: Received[] = [];
  let socket: CoreSocket | undefined;
  let sessions = 0;

  const httpsServer: HttpsServer = createHttpsServer({ cert: options.cert, key: options.key });
  const wss = new WebSocketServer({ server: httpsServer });
  wss.on("connection", (connection) => {
    sessions += 1;
    socket = connection;
    connection.on("message", (data, isBinary) => {
      if (isBinary) {
        received.push({ binary: Buffer.from(data as Buffer) });
        return;
      }
      const raw = data.toString();
      received.push({ control: parseControlMessage(raw), raw });
    });
    connection.send(
      serializeControlMessage({
        t: "welcome",
        clusterId: "cluster-1",
        sessionId: `session-${sessions}`,
        ...(options.protocol === undefined ? {} : { protocol: options.protocol }),
      }),
    );
  });
  await new Promise<void>((resolve) => httpsServer.listen(0, "127.0.0.1", resolve));
  const { port } = httpsServer.address() as AddressInfo;

  return {
    url: `wss://127.0.0.1:${port}/tunnel`,
    received,
    get sessions() {
      return sessions;
    },
    samples() {
      const found: { message: SampleMessage; payload: Buffer }[] = [];
      for (let index = 0; index < received.length; index += 1) {
        const message = received[index]?.control;
        if (message?.t !== "sample") continue;
        const next = received[index + 1]?.binary;
        assert.ok(next, `the sample message at ${index} was not followed by a binary frame`);
        const decoded = decodeBodyFrame(next);
        assert.equal(decoded?.requestId, SAMPLE_FRAME_REQUEST_ID);
        found.push({ message, payload: Buffer.from(decoded!.payload) });
      }
      return found;
    },
    send(message) {
      socket?.send(serializeControlMessage(message));
    },
    drop() {
      socket?.terminate();
    },
    close: () =>
      new Promise<void>((resolve) => {
        for (const client of wss.clients) client.terminate();
        wss.close();
        httpsServer.close(() => resolve());
      }),
  };
}

/** The parts of `AgentConfig` every CA test shares; only `coreUrl` and `coreCaFile` vary. */
function caTestConfig(coreUrl: string, coreCaFile?: string): AgentConfig {
  return {
    coreUrl,
    clusterId: "cluster-1",
    token: "agent-token",
    kubeMode: "kubeconfig",
    // Short and bounded, so a negative probe's "it never connects" assertion
    // does not have to wait out a realistic production backoff.
    reconnectMinMs: 30,
    reconnectMaxMs: 60,
    kubeletInsecureTls: false,
    // The collector is irrelevant to what these tests measure and would only
    // add an unreachable-apiserver's worth of noise to the log assertions.
    metricsEnabled: false,
    ...(coreCaFile ? { coreCaFile } : {}),
  };
}

test("YEKE_CORE_CA_FILE naming the root trusts a server presenting leaf+intermediate (Node cannot anchor on the intermediate alone)", async () => {
  const fixture = await chainA();
  process.env.KUBECONFIG = await kubeconfig();
  const directory = await mkdtemp(join(tmpdir(), "yeke-agent-tunnel-ca-"));
  const caFile = join(directory, "ca.crt");
  await writeFile(caFile, fixture.rootCert);

  const core = await secureFakeCore({ cert: fixture.serverChainPem, key: fixture.leafKey, protocol: 5 });
  const client = new TunnelClient(caTestConfig(core.url, caFile));
  try {
    await client.start();
    await until("the agent trusts core's certificate and completes the handshake", () => client.protocolVersion === 5);
    assert.equal(core.sessions, 1);
  } finally {
    await client.stop();
    await core.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test("K15: hello reports the sha256 fingerprint of the loaded root, matching openssl's own fingerprint", async () => {
  const fixture = await chainA();
  process.env.KUBECONFIG = await kubeconfig();
  const directory = await mkdtemp(join(tmpdir(), "yeke-agent-tunnel-ca-hello-"));
  const caFile = join(directory, "ca.crt");
  await writeFile(caFile, fixture.rootCert);

  const core = await secureFakeCore({ cert: fixture.serverChainPem, key: fixture.leafKey, protocol: 5 });
  const client = new TunnelClient(caTestConfig(core.url, caFile));
  try {
    await client.start();
    await until("the handshake completes", () => client.protocolVersion === 5);
    await until("the hello control message arrived", () => core.received.some((r) => r.control?.t === "hello"));

    const { stdout } = await run("openssl", ["x509", "-in", caFile, "-fingerprint", "-sha256", "-noout"]);
    const opensslFingerprint = stdout.trim().split("=")[1];

    assert.deepEqual(rawHello(core).coreCaRoots, [opensslFingerprint]);
  } finally {
    await client.stop();
    await core.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test("K15: hello reports an empty coreCaRoots array when no corporate CA is configured", async () => {
  process.env.KUBECONFIG = await kubeconfig();
  const core = await fakeCore(5);
  const client = new TunnelClient(caTestConfig(core.url));
  try {
    await client.start();
    await until("the handshake completes", () => client.protocolVersion === 5);
    await until("the hello control message arrived", () => core.received.some((r) => r.control?.t === "hello"));

    assert.deepEqual(rawHello(core).coreCaRoots, []);
  } finally {
    await client.stop();
    await core.close();
  }
});

test("without YEKE_CORE_CA_FILE the same server is untrusted, and the error line names the remedy", async () => {
  const fixture = await chainA();
  process.env.KUBECONFIG = await kubeconfig();
  const core = await secureFakeCore({ cert: fixture.serverChainPem, key: fixture.leafKey, protocol: 5 });
  const originalError = console.error;
  const lines: string[] = [];
  console.error = (...args: unknown[]) => void lines.push(args.join(" "));
  const client = new TunnelClient(caTestConfig(core.url));
  try {
    await client.start();
    await settle();
    assert.equal(client.protocolVersion, 0, "the handshake must never complete against an untrusted certificate");
    assert.equal(core.sessions, 0, "the TLS handshake itself must fail, before any WebSocket upgrade");
    assert.ok(
      lines.some((line) => line.includes("YEKE_CORE_CA_FILE") && line.includes("not trusted")),
      `no connection-error line named the remedy:\n${JSON.stringify(lines, null, 2)}`,
    );
  } finally {
    console.error = originalError;
    await client.stop();
    await core.close();
  }
});

test("the file is re-read on every connection attempt: a wrong root fails, and fixing the file makes the very next reconnect succeed (rotation)", async () => {
  const fixtureA = await chainA();
  const fixtureB = await chainB();
  process.env.KUBECONFIG = await kubeconfig();
  const directory = await mkdtemp(join(tmpdir(), "yeke-agent-tunnel-ca-"));
  const caFile = join(directory, "ca.crt");
  // The server speaks chain B; the file starts out with chain A's (unrelated)
  // root, so the very first attempt must fail — proving the second success
  // below comes from a fresh read, not a cached one from `start()`.
  await writeFile(caFile, fixtureA.rootCert);

  const core = await secureFakeCore({ cert: fixtureB.serverChainPem, key: fixtureB.leafKey, protocol: 5 });
  const client = new TunnelClient(caTestConfig(core.url, caFile));
  try {
    await client.start();
    await settle();
    assert.equal(client.protocolVersion, 0, "chain A's root must not verify chain B's certificate");
    assert.equal(core.sessions, 0);

    await writeFile(caFile, fixtureB.rootCert);

    await until("the reconnect re-read the file and picked up the corrected root", () => client.protocolVersion === 5);
    assert.equal(core.sessions, 1, "exactly the reconnect that followed the fix reached the server");

    // K15 addendum: the hello that follows the fix must carry fixture B's
    // root — the fresh read this test's title is about, not a value cached
    // from the failed first attempt (which never got far enough to send a
    // hello at all: `open` never fires on a TLS handshake that fails).
    await until("the hello control message arrived", () => core.received.some((r) => r.control?.t === "hello"));
    const rootB = new X509Certificate(fixtureB.rootCert);
    assert.deepEqual(rawHello(core).coreCaRoots, [rootB.fingerprint256]);
  } finally {
    await client.stop();
    await core.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test("when the CA file becomes unreadable, the last known good set is kept and the tunnel survives", async () => {
  const fixture = await chainA();
  process.env.KUBECONFIG = await kubeconfig();
  const directory = await mkdtemp(join(tmpdir(), "yeke-agent-tunnel-ca-"));
  const caFile = join(directory, "ca.crt");
  await writeFile(caFile, fixture.rootCert);

  const core = await secureFakeCore({ cert: fixture.serverChainPem, key: fixture.leafKey, protocol: 5 });
  const originalWarn = console.warn;
  const lines: string[] = [];
  console.warn = (...args: unknown[]) => void lines.push(args.join(" "));
  const client = new TunnelClient(caTestConfig(core.url, caFile));
  try {
    await client.start();
    await until("the first connection succeeds with the correct root", () => client.protocolVersion === 5);
    assert.equal(core.sessions, 1);

    // Corrupt the file in place: the next `#connect` must fail to re-read it.
    await writeFile(caFile, "not a certificate\n");
    core.drop();

    await until(
      "the agent reconnected using the LAST KNOWN GOOD set, not a broken fresh read",
      () => core.sessions === 2 && client.protocolVersion === 5,
    );
    assert.ok(
      lines.some((line) => line.includes("core CA file could not be re-read") && line.includes("last known set")),
      `no warning line reported the unreadable file:\n${JSON.stringify(lines, null, 2)}`,
    );
  } finally {
    console.warn = originalWarn;
    await client.stop();
    await core.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test("the startup CA log line is written once, on the first successful load, naming the file and the root's fingerprint", async () => {
  const fixture = await chainA();
  process.env.KUBECONFIG = await kubeconfig();
  const directory = await mkdtemp(join(tmpdir(), "yeke-agent-tunnel-ca-"));
  const caFile = join(directory, "ca.crt");
  await writeFile(caFile, fixture.rootCert);

  const core = await secureFakeCore({ cert: fixture.serverChainPem, key: fixture.leafKey, protocol: 5 });
  const originalLog = console.log;
  const lines: string[] = [];
  console.log = (...args: unknown[]) => void lines.push(args.join(" "));
  const client = new TunnelClient(caTestConfig(core.url, caFile));
  try {
    await client.start();
    await until("the first connection succeeds", () => client.protocolVersion === 5);

    const caLines = lines.filter((line) => line.startsWith("[agent] core CA:"));
    assert.equal(caLines.length, 1, `expected exactly one startup CA line:\n${JSON.stringify(lines, null, 2)}`);
    assert.ok(caLines[0]?.includes(caFile));
    assert.ok(caLines[0]?.includes("1 root(s)"));

    // A reconnect (the file unchanged) must NOT repeat the line — it is a
    // startup announcement, not a per-attempt one.
    core.drop();
    await until("the agent reconnected", () => core.sessions === 2);
    assert.equal(
      lines.filter((line) => line.startsWith("[agent] core CA:")).length,
      1,
      "a routine reconnect must not repeat the startup CA line",
    );
  } finally {
    console.log = originalLog;
    await client.stop();
    await core.close();
    await rm(directory, { recursive: true, force: true });
  }
});

test("K16: an expired root alongside a valid one does not stop the agent from starting or connecting; the expired one is skipped with a warning", async () => {
  const fixture = await chainA();
  process.env.KUBECONFIG = await kubeconfig();
  const directory = await mkdtemp(join(tmpdir(), "yeke-agent-tunnel-ca-expired-"));
  const caFile = join(directory, "ca.crt");
  // Before K16, ANY expired certificate in this file — even alongside a
  // perfectly good root — made `loadCoreCa` throw on the very first load,
  // and that first load's failure is the one `#loadCoreCaForConnect` lets
  // propagate out of `start()` (see its own comment): the agent would never
  // have come up at all. This is the regression that decision would be.
  const expiredRoot = await createExpiredRootCert(directory);
  await writeFile(caFile, Buffer.concat([expiredRoot, fixture.rootCert]));

  const core = await secureFakeCore({ cert: fixture.serverChainPem, key: fixture.leafKey, protocol: 5 });
  const originalWarn = console.warn;
  const lines: string[] = [];
  console.warn = (...args: unknown[]) => void lines.push(args.join(" "));
  const client = new TunnelClient(caTestConfig(core.url, caFile));
  try {
    await client.start();
    await until("the agent connects using the still-valid root, despite the expired one in the file", () => client.protocolVersion === 5);
    assert.equal(core.sessions, 1);
    assert.ok(
      lines.some((line) => line.includes("skipping expired certificate")),
      `no warning line reported the skipped expired root:\n${JSON.stringify(lines, null, 2)}`,
    );
  } finally {
    console.warn = originalWarn;
    await client.stop();
    await core.close();
    await rm(directory, { recursive: true, force: true });
  }
});

/**
 * ─── Independent finding, 15.09.2026: `NODE_EXTRA_CA_CERTS` / the system CA
 * store must not be dropped by `YEKE_CORE_CA_FILE` ────────────────────────
 *
 * `NODE_EXTRA_CA_CERTS` is read once, at process startup — this repository's
 * other tests all run inside ONE `tsx --test` process, so none of them could
 * ever set it and see an effect. The only honest way to measure it is a
 * SEPARATE process started with the variable already in its environment,
 * which is what this test does (`execFileSync`, the same pattern
 * `apps/cli/src/ca.test.ts`'s equivalent measurement uses in the product
 * monorepo).
 */
test("the agent's own CA addition does not drop the operator's NODE_EXTRA_CA_CERTS root: a server signed ONLY by it, with YEKE_CORE_CA_FILE naming an unrelated root, still connects", async () => {
  assert.ok(
    await opensslAvailable(),
    "NOT MEASURED: openssl is not on PATH, so this finding was not checked on this machine. Install openssl and run the gate again.",
  );

  const directory = await mkdtemp(join(tmpdir(), "yeke-agent-extra-ca-"));
  try {
    // Two UNRELATED chains: `extra` is what the server is actually signed by
    // (reachable only through `NODE_EXTRA_CA_CERTS`) and `given` is what
    // `YEKE_CORE_CA_FILE` names — a root that cannot verify this server at
    // all. If the connection succeeds, it can only be because
    // `defaultCoreCaCertificates()` picked up `extra` from the process's own
    // default trust store; `given`'s root plays no part in it.
    const extra = await createChainTlsFixture(directory, { commonName: "extra-root" });
    const given = await createChainTlsFixture(directory, { commonName: "given-root" });

    const extraRootFile = join(directory, "extra-root.crt");
    await writeFile(extraRootFile, extra.rootCert);
    const givenCaFile = join(directory, "given-ca.crt");
    await writeFile(givenCaFile, given.rootCert);
    const kubeconfigFile = join(directory, "kubeconfig");
    await writeFile(
      kubeconfigFile,
      [
        "apiVersion: v1",
        "kind: Config",
        "clusters:",
        "  - name: unreachable",
        "    cluster:",
        "      server: https://127.0.0.1:1",
        "contexts:",
        "  - name: unreachable",
        "    context:",
        "      cluster: unreachable",
        "      user: unreachable",
        "current-context: unreachable",
        "users:",
        "  - name: unreachable",
        "    user:",
        "      token: not-used",
        "",
      ].join("\n"),
    );

    // A minimal control plane and a `TunnelClient`, both built from THIS
    // repository's real source (`./src/tunnel-client.ts`, resolved relative
    // to `cwd` below — the same reason `ca.test.ts`'s equivalent measurement
    // uses a relative specifier rather than a package name): the server
    // presents `extra`'s chain and never even sees `given`.
    const script = `
      import { createServer as createHttpsServer } from "node:https";
      import { WebSocketServer } from "ws";
      import { serializeControlMessage } from "@nairotech/yeke-tunnel";
      import { TunnelClient } from "./src/tunnel-client.ts";

      const cert = Buffer.from(process.env.SERVER_CERT_PEM, "utf8");
      const key = Buffer.from(process.env.SERVER_KEY_PEM, "utf8");

      const httpsServer = createHttpsServer({ cert, key });
      const wss = new WebSocketServer({ server: httpsServer });
      let sessions = 0;
      wss.on("connection", (connection) => {
        sessions += 1;
        connection.send(
          serializeControlMessage({ t: "welcome", clusterId: "cluster-1", sessionId: "session-1", protocol: 5 }),
        );
      });
      await new Promise((resolve) => httpsServer.listen(0, "127.0.0.1", resolve));
      const { port } = httpsServer.address();

      process.env.KUBECONFIG = process.env.PROBE_KUBECONFIG;

      const client = new TunnelClient({
        coreUrl: \`wss://127.0.0.1:\${port}/tunnel\`,
        clusterId: "cluster-1",
        token: "agent-token",
        kubeMode: "kubeconfig",
        reconnectMinMs: 30,
        reconnectMaxMs: 60,
        kubeletInsecureTls: false,
        metricsEnabled: false,
        coreCaFile: process.env.GIVEN_CA_FILE,
      });

      await client.start();
      const deadline = Date.now() + 5000;
      while (client.protocolVersion !== 5 && Date.now() < deadline) {
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
      const ok = client.protocolVersion === 5 && sessions === 1;
      await client.stop();
      httpsServer.close();
      process.stdout.write(ok ? "true" : "false");
    `;

    const projectRoot = join(import.meta.dirname, "..");
    const out = execFileSync(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], {
      cwd: projectRoot,
      env: {
        ...process.env,
        // The one thing that makes this a SEPARATE-process test: read only at
        // startup, so it must already be set before this child's Node begins.
        NODE_EXTRA_CA_CERTS: extraRootFile,
        GIVEN_CA_FILE: givenCaFile,
        PROBE_KUBECONFIG: kubeconfigFile,
        SERVER_CERT_PEM: extra.serverChainPem.toString("utf8"),
        SERVER_KEY_PEM: extra.leafKey.toString("utf8"),
      },
      encoding: "utf8",
      timeout: 15_000,
    });
    // The child is a real `TunnelClient`, so its own `[agent] ...` log lines
    // (kubeconfig identity, the CA startup line, `core connection opened`,
    // `registered`) share stdout with the one line this probe cares about —
    // only the LAST line is the verdict.
    const verdict = out.trim().split("\n").at(-1);
    assert.equal(
      verdict,
      "true",
      "the child process must connect using the NODE_EXTRA_CA_CERTS root, which YEKE_CORE_CA_FILE's own bundle cannot verify:\n" +
        out,
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

/**
 * ─── Independent finding, 15.09.2026: the startup CA line goes stale across
 * a rotation ────────────────────────────────────────────────────────────
 *
 * "The startup CA log line is written once, on the first successful load"
 * (the test above this section) measured exactly that — once, ever — and a
 * full rotation (architecture decision §3.10) changes the loaded root SET
 * *twice* while the pod is never restarted. Measured directly: the file
 * changed from one root to two, six reconnects later there was still no
 * second line, and the one line that existed still said "1 root(s)". §3.14
 * claims this line is what makes "which CA is distributed" auditable; that
 * claim does not survive a rotation under the old rule.
 */
test("the startup CA line is re-printed once when the loaded root SET changes (rotation), and stays silent on a reconnect that re-reads an UNCHANGED file", async () => {
  const fixtureA = await chainA();
  const fixtureB = await chainB();
  process.env.KUBECONFIG = await kubeconfig();
  const directory = await mkdtemp(join(tmpdir(), "yeke-agent-tunnel-ca-rotation-log-"));
  const caFile = join(directory, "ca.crt");
  await writeFile(caFile, fixtureA.rootCert);

  // The server keeps presenting fixture A's certificate for the whole test:
  // this measures whether the agent NOTICES its loaded root set changing,
  // not whether TLS trust changes — rotation step 1 (§3.10) adds a new root
  // without core's own certificate moving yet, for exactly this reason.
  const core = await secureFakeCore({ cert: fixtureA.serverChainPem, key: fixtureA.leafKey, protocol: 5 });
  const originalLog = console.log;
  const lines: string[] = [];
  console.log = (...args: unknown[]) => void lines.push(args.join(" "));
  const client = new TunnelClient(caTestConfig(core.url, caFile));
  const caLines = () => lines.filter((line) => line.startsWith("[agent] core CA:"));
  try {
    await client.start();
    await until("the first connection succeeds", () => client.protocolVersion === 5);
    assert.equal(
      caLines().length,
      1,
      `expected exactly one startup CA line after the first load:\n${JSON.stringify(lines, null, 2)}`,
    );
    assert.ok(caLines()[0]?.includes("1 root(s)"));

    // Rotation step 1: the OLD root stays, a NEW (unrelated) one is added.
    await writeFile(caFile, Buffer.concat([fixtureA.rootCert, fixtureB.rootCert]));
    core.drop();
    await until(
      "the reconnect re-read the two-root file and re-trusted fixture A's certificate",
      () => core.sessions === 2 && client.protocolVersion === 5,
    );
    assert.equal(
      caLines().length,
      2,
      `expected a SECOND startup CA line once the loaded root set changed:\n${JSON.stringify(lines, null, 2)}`,
    );
    assert.ok(
      caLines()[1]?.includes("2 root(s)"),
      `the new line must report the new set, not repeat the old one:\n${JSON.stringify(lines, null, 2)}`,
    );

    // A routine reconnect with the file UNCHANGED (still the two-root set)
    // must stay silent — the "not on every reconnect" half of the rule,
    // undisturbed by this fix.
    core.drop();
    await until(
      "the second reconnect re-read the same two-root file",
      () => core.sessions === 3 && client.protocolVersion === 5,
    );
    assert.equal(
      caLines().length,
      2,
      `a reconnect against an UNCHANGED file must not repeat the startup CA line:\n${JSON.stringify(lines, null, 2)}`,
    );
  } finally {
    console.log = originalLog;
    await client.stop();
    await core.close();
    await rm(directory, { recursive: true, force: true });
  }
});

/**
 * ─── Independent finding, 15.09.2026: more than 16 roots leaves the tunnel
 * half-open ───────────────────────────────────────────────────────────────
 *
 * `HelloMessage.coreCaRoots` (K15) is capped at 16 items on the wire
 * (`packages/tunnel/src/tunnel.ts`, architecture decision §3.15). Measured:
 * with 17 roots loaded, the agent sent an over-the-cap array, core rejected
 * the `hello`, and the tunnel never finished negotiating — the agent's own
 * log showed nothing past `[agent] core connection opened`; no `welcome`
 * ever arrived, so the metrics collector never started either. Core's own
 * fix (rejecting an oversized `hello` explicitly, with a line naming why)
 * is a separate change; this is the agent's half — leave the field out
 * entirely once the loaded set will not fit, the same "absent means
 * unknown or unreportable" shape an agent that predates the field already
 * produces.
 */
test("with more than 16 valid roots, hello.coreCaRoots is left OUT entirely and a limit warning is logged once (not on every reconnect)", async () => {
  const fixture = await chainA();
  process.env.KUBECONFIG = await kubeconfig();
  const directory = await mkdtemp(join(tmpdir(), "yeke-agent-tunnel-ca-oversized-"));
  const caFile = join(directory, "ca.crt");
  try {
    // fixture.rootCert (the one that actually verifies the server) plus 16
    // more distinct, unrelated roots: 17 in total, one over the wire's cap.
    const extraRoots = await Promise.all(
      Array.from({ length: 16 }, (_, index) => createRootCert(directory, { commonName: `oversized-root-${index}` })),
    );
    await writeFile(caFile, Buffer.concat([fixture.rootCert, ...extraRoots]));

    const core = await secureFakeCore({ cert: fixture.serverChainPem, key: fixture.leafKey, protocol: 5 });
    const originalWarn = console.warn;
    const lines: string[] = [];
    console.warn = (...args: unknown[]) => void lines.push(args.join(" "));
    const client = new TunnelClient(caTestConfig(core.url, caFile));
    const limitLines = () => lines.filter((line) => line.includes("more than hello.coreCaRoots can report"));
    try {
      await client.start();
      // The handshake itself does not depend on hello at all (core replies
      // with `welcome` unconditionally in this fake); what matters is what
      // hello CARRIED, which is why the assertion below reads the raw wire
      // bytes rather than trusting the connection succeeding.
      await until("the handshake completes despite 17 loaded roots", () => client.protocolVersion === 5);
      await until("the hello control message arrived", () => core.received.some((r) => r.control?.t === "hello"));

      const entry = core.received.find((r) => r.control?.t === "hello")!;
      const raw = JSON.parse(entry.raw!) as Record<string, unknown>;
      assert.equal(
        "coreCaRoots" in raw,
        false,
        `hello must not carry coreCaRoots at all past the wire limit:\n${JSON.stringify(raw, null, 2)}`,
      );
      assert.equal(
        limitLines().length,
        1,
        `expected exactly one over-limit warning:\n${JSON.stringify(lines, null, 2)}`,
      );

      // A routine reconnect against the SAME (still 17-root) file must not
      // repeat the warning.
      core.drop();
      await until("the agent reconnected", () => core.sessions === 2 && client.protocolVersion === 5);
      assert.equal(
        limitLines().length,
        1,
        `a reconnect against an UNCHANGED file must not repeat the over-limit warning:\n${JSON.stringify(lines, null, 2)}`,
      );
    } finally {
      console.warn = originalWarn;
      await client.stop();
      await core.close();
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("a duplicated root does not count twice toward the 16-root wire limit: 16 distinct roots plus one repeat still reports hello.coreCaRoots", async () => {
  const fixture = await chainA();
  process.env.KUBECONFIG = await kubeconfig();
  const directory = await mkdtemp(join(tmpdir(), "yeke-agent-tunnel-ca-dedup-"));
  const caFile = join(directory, "ca.crt");
  try {
    // fixture.rootCert once more (so the count would read 17 if a duplicate
    // PEM block were naively counted) plus 15 other distinct roots: 16
    // DISTINCT roots in total, at the limit rather than over it.
    const extraRoots = await Promise.all(
      Array.from({ length: 15 }, (_, index) => createRootCert(directory, { commonName: `dedup-root-${index}` })),
    );
    await writeFile(caFile, Buffer.concat([fixture.rootCert, fixture.rootCert, ...extraRoots]));

    const core = await secureFakeCore({ cert: fixture.serverChainPem, key: fixture.leafKey, protocol: 5 });
    const client = new TunnelClient(caTestConfig(core.url, caFile));
    try {
      await client.start();
      await until("the handshake completes", () => client.protocolVersion === 5);
      await until("the hello control message arrived", () => core.received.some((r) => r.control?.t === "hello"));

      const entry = core.received.find((r) => r.control?.t === "hello")!;
      const raw = JSON.parse(entry.raw!) as { coreCaRoots?: readonly string[] };
      assert.ok(raw.coreCaRoots, "hello must carry coreCaRoots: the duplicate must not have pushed the count over 16");
      assert.equal(raw.coreCaRoots.length, 16);
      assert.equal(new Set(raw.coreCaRoots).size, 16, "every reported fingerprint must be distinct");
    } finally {
      await client.stop();
      await core.close();
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

/**
 * ─── Independent finding, 15.09.2026: the K16 skip warning repeated on
 * every reconnect ────────────────────────────────────────────────────────
 *
 * Measured: 10 reconnects against an unchanged file with one expired root
 * in it produced 10 identical `[agent] core CA: skipping expired
 * certificate ...` lines. `loadCoreCa` used to print that line itself, and
 * `#loadCoreCaForConnect` calls it fresh on every attempt (§3.10); the
 * architecture decision's own K6b live-measurement criterion says "one
 * line", the same rate the K15 root-set line already follows. `loadCoreCa`
 * now only reports what it skipped (`CoreCaBundle.skippedExpired`); this
 * test measures that `TunnelClient` prints it at the K6b rate.
 */
test("K16 finding: the 'skipping expired certificate(s)' warning is printed once per distinct skipped SET, not on every reconnect", async () => {
  const fixtureA = await chainA();
  process.env.KUBECONFIG = await kubeconfig();
  const directory = await mkdtemp(join(tmpdir(), "yeke-agent-tunnel-ca-skip-log-"));
  const caFile = join(directory, "ca.crt");
  const expiredX = await createExpiredRootCert(directory, { commonName: "expired-x" });
  await writeFile(caFile, Buffer.concat([expiredX, fixtureA.rootCert]));

  const core = await secureFakeCore({ cert: fixtureA.serverChainPem, key: fixtureA.leafKey, protocol: 5 });
  const originalWarn = console.warn;
  const lines: string[] = [];
  console.warn = (...args: unknown[]) => void lines.push(args.join(" "));
  const client = new TunnelClient(caTestConfig(core.url, caFile));
  const skipLines = () => lines.filter((line) => line.includes("skipping expired certificate"));
  try {
    await client.start();
    await until("the first connection succeeds", () => client.protocolVersion === 5);
    assert.equal(
      skipLines().length,
      1,
      `expected exactly one skip warning after the first load:\n${JSON.stringify(lines, null, 2)}`,
    );

    // Two routine reconnects against the SAME (unchanged) file must not
    // repeat it — this is the 10-reconnects-10-lines regression, shortened.
    core.drop();
    await until("the second connection succeeds", () => core.sessions === 2 && client.protocolVersion === 5);
    core.drop();
    await until("the third connection succeeds", () => core.sessions === 3 && client.protocolVersion === 5);
    assert.equal(
      skipLines().length,
      1,
      `reconnects against an UNCHANGED file must not repeat the skip warning:\n${JSON.stringify(lines, null, 2)}`,
    );

    // The skipped SET changes (a second, DIFFERENT expired root joins the
    // file): the warning must fire again, exactly once, for the new set.
    const expiredY = await createExpiredRootCert(directory, { commonName: "expired-y" });
    await writeFile(caFile, Buffer.concat([expiredX, expiredY, fixtureA.rootCert]));
    core.drop();
    await until(
      "the fourth connection re-read the changed file",
      () => core.sessions === 4 && client.protocolVersion === 5,
    );
    assert.equal(
      skipLines().length,
      2,
      `expected a SECOND skip warning once the skipped set changed:\n${JSON.stringify(lines, null, 2)}`,
    );

    // Another reconnect against THIS (now unchanged) two-cert file stays
    // silent again.
    core.drop();
    await until("the fifth connection succeeds", () => core.sessions === 5 && client.protocolVersion === 5);
    assert.equal(
      skipLines().length,
      2,
      `a reconnect against the unchanged two-cert file must not repeat the warning:\n${JSON.stringify(lines, null, 2)}`,
    );
  } finally {
    console.warn = originalWarn;
    await client.stop();
    await core.close();
    await rm(directory, { recursive: true, force: true });
  }
});

/**
 * ─── Independent finding, 15.09.2026: `hello` rejected with 1008 reconnects
 * once a second forever ─────────────────────────────────────────────────
 *
 * Measured against a real `TunnelClient`: a control plane that closes every
 * `hello` with 1008 (`PROTOCOL_UNSUPPORTED` — core's real code for a `hello`
 * it will not accept) never let the backoff climb past its floor — 11
 * connection attempts in 10 seconds against `reconnectMinMs: 1000`. The
 * cause was `#backoff`'s reset living in the socket's `open` handler:
 * `open` only proves the TCP+TLS handshake succeeded, and `hello` goes out
 * from that same handler — core can still refuse it and close with no
 * `welcome` ever sent. Every such attempt's `open` re-armed the SAME floor
 * the immediately-following rejection should have been backing off from. A
 * full TLS handshake, a token check on core's side, and a log line on each
 * end, on a one-second clock, indefinitely — roughly 86,000 times a day for
 * one misbehaving or out-of-date agent.
 *
 * The two tests below share the shape of `#backoff`'s own file-header
 * comment: one server that never sends `welcome` (this one) must show the
 * delay CLIMBING; one that does send it (the next test) must show the delay
 * staying at the floor every time, proving the fix did not turn every
 * reconnect slow. Real elapsed time is measured (`Date.now()` between
 * connections) — there is no injectable clock for `setTimeout` here — so
 * the assertions compare the LAST gap against the FIRST by a wide margin
 * rather than checking exact doubling, to stay robust against scheduler
 * jitter on a loaded machine.
 */
test("a control plane that closes every hello with 1008 (never sending welcome) makes the reconnect delay CLIMB, not sit at the floor", async () => {
  process.env.KUBECONFIG = await kubeconfig();
  const server = new WebSocketServer({ host: "127.0.0.1", port: 0 });
  const connectTimes: number[] = [];
  server.on("connection", (connection) => {
    connectTimes.push(Date.now());
    // No `welcome`, ever — this is core's real rejection path (measured
    // finding): the agent's `hello` is read and refused, not ignored.
    connection.on("message", () => {
      connection.close(1008, "protocol unsupported");
    });
  });
  await new Promise<void>((resolve) => server.once("listening", resolve));
  const { port } = server.address() as AddressInfo;

  const client = new TunnelClient({
    coreUrl: `ws://127.0.0.1:${port}/tunnel`,
    clusterId: "cluster-1",
    token: "agent-token",
    kubeMode: "kubeconfig",
    reconnectMinMs: 15,
    reconnectMaxMs: 2_000,
    kubeletInsecureTls: false,
    metricsEnabled: false,
  });
  try {
    await client.start();
    await until("at least six rejected connection attempts", () => connectTimes.length >= 6);

    const gaps = connectTimes.slice(1).map((t, i) => t - connectTimes[i]!);
    assert.ok(
      gaps.at(-1)! >= gaps[0]! * 4,
      `expected the delay to climb well past the floor (gaps: ${JSON.stringify(gaps)})`,
    );
  } finally {
    await client.stop();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

test("a session that DID register (received welcome) and later drops keeps reconnecting from reconnectMinMs, every time — not an accumulated backoff", async () => {
  const core = await fakeCore(5);
  process.env.KUBECONFIG = await kubeconfig();
  const client = new TunnelClient({
    coreUrl: core.url,
    clusterId: "cluster-1",
    token: "agent-token",
    kubeMode: "kubeconfig",
    reconnectMinMs: 15,
    reconnectMaxMs: 2_000,
    kubeletInsecureTls: false,
    metricsEnabled: false,
  });
  const gaps: number[] = [];
  try {
    await client.start();
    await until("the first session registers", () => client.protocolVersion === 5);

    let last = Date.now();
    for (let attempt = 0; attempt < 3; attempt += 1) {
      core.drop();
      await until(
        `reconnect ${attempt + 2} registers`,
        () => core.sessions === attempt + 2 && client.protocolVersion === 5,
      );
      const now = Date.now();
      gaps.push(now - last);
      last = now;
    }

    // Every gap stays near the floor: if the reset had NOT happened on each
    // `welcome`, later gaps would climb the same way the previous test's
    // do. A generous ceiling — well under one doubling of the 15ms floor —
    // is enough to tell the two shapes apart without being timing-brittle.
    for (const [index, gap] of gaps.entries()) {
      assert.ok(gap < 60, `reconnect ${index + 2} took ${gap}ms, expected near the 15ms floor: ${JSON.stringify(gaps)}`);
    }
  } finally {
    await client.stop();
    await core.close();
  }
});


// ─── Session ownership (`TunnelSession`, 12.10.2026) ─────────────────────────
//
// Each test below was first run against the code before `session.ts` (base
// 4751dc7) and failed there; the failure it reproduced is named in the test.
// The invariants they pin are listed in `session.ts`'s header: a message goes
// only to the session it belongs to, a record is changed only by its owner,
// nothing is written for an id the control plane has forgotten, one id is one
// record, a session the agent has given up on starts nothing new.

/** Messages on one socket are handled in order: once the `pong` is back, everything sent before the `ping` was handled too. */
async function handled(core: FakeCore, ts: number): Promise<void> {
  const mark = core.received.length;
  core.send({ t: "ping", ts });
  await until(`the agent answered ping ${ts}`, () =>
    core.received.slice(mark).some((r) => r.control?.t === "pong" && r.control.ts === ts),
  );
}

/** Captures `console.warn` lines until `restore()`. */
function warnLines(): { readonly lines: string[]; restore(): void } {
  const lines: string[] = [];
  const original = console.warn;
  console.warn = (...args: unknown[]) => void lines.push(args.join(" "));
  return {
    lines,
    restore() {
      console.warn = original;
    },
  };
}

test("a duplicate `req` id in one session is ignored: the apiserver sees one request, and after a drop nothing of it reaches the next session", async () => {
  // Base: a second `req` for id 1 overwrote the first one's entry, so the
  // first handler was never aborted; after the drop its watch went on writing
  // into session 2 under an id session 2 never allocated (and `stop()` then
  // waited on it).
  const responses: ServerResponse[] = [];
  const api = await fakeApiserver((_req, res) => {
    responses.push(res);
    res.writeHead(200, { "content-type": "application/json" });
    res.write(`${JSON.stringify({ type: "ADDED", n: responses.length })}\n`);
  });
  const kc = await kubeconfigFor(api.url, ["      token: t"]);
  const h = await harness({ kubeconfig: kc.path });
  try {
    await until("the collector has started", () => h.starts === 1);
    h.core.send({ t: "req", id: 1, method: "GET", path: "/api/v1/pods", query: "watch=true&copy=1", headers: {}, hasBody: false });
    await until("the first watch is flowing", () => bodyBytesFor(h.core, 1) > 0);
    h.core.send({ t: "req", id: 1, method: "GET", path: "/api/v1/pods", query: "watch=true&copy=2", headers: {}, hasBody: false });
    h.core.send({ t: "req", id: 1, method: "GET", path: "/api/v1/pods", query: "watch=true&copy=3", headers: {}, hasBody: false });
    await handled(h.core, 11);
    await settle();
    assert.equal(h.client.inFlightCount, 1);

    h.core.drop();
    await until("the agent reconnected", () => h.core.sessions === 2 && h.sink!.ready);
    await until("the drop closed the first watch", () => api.closed >= 1);
    const mark = h.core.received.length;
    // The apiserver emits one more event on every watch still open: only a
    // watch nobody stopped can carry it to the wire.
    for (const res of responses) if (!res.destroyed) res.write(`${JSON.stringify({ type: "MODIFIED" })}\n`);
    await settle();
    await settle();

    assert.deepEqual(
      { seen: [...api.seen], closed: api.closed, session2ForId1: bodyFramesFor(h.core, 1, mark) },
      { seen: ["GET /api/v1/pods?watch=true&copy=1"], closed: 1, session2ForId1: [] },
      "a duplicate `req` was applied, or its watch outlived the session",
    );
  } finally {
    await api.close();
    await h.close();
    await rm(kc.directory, { recursive: true, force: true });
  }
});

test("one id is one record across kinds: a `req` for an open stream's id and a `stropen` for a pending request's id are both ignored", async () => {
  // Base: the `stropen` duplicate check looked only at streams and the `req`
  // branch had none, so the apiserver was asked for both; body frames, `credit`
  // and `cancel` for the id would then reach two records.
  const api = await fakeStreamApiserver();
  const kc = await kubeconfigFor(api.url, ["      token: t"]);
  const h = await harness({ kubeconfig: kc.path });
  try {
    await until("the collector has started", () => h.starts === 1);
    h.core.send({ t: "stropen", id: 1, path: EXEC_PATH, query: "command=sh", protocols: EXEC_PROTOCOLS });
    await until("stream 1 is open", () => controlFor(h.core, 1).includes("strok"));
    // A request still waiting for its body holds id 2.
    h.core.send({ t: "req", id: 2, method: "PATCH", path: "/api/v1/namespaces/default/configmaps/x", headers: {}, hasBody: true });
    await until("request 2 is in flight", () => h.client.inFlightCount === 1);
    const mark = h.core.received.length;

    h.core.send({ t: "req", id: 1, method: "GET", path: "/api/v1/pods", headers: {}, hasBody: false });
    h.core.send({ t: "stropen", id: 2, path: EXEC_PATH, query: "command=second", protocols: EXEC_PROTOCOLS });
    await handled(h.core, 12);
    await settle();
    // Stream 1 is still the stream it was.
    api.sockets[0]!.write(serverFrame(0x2, FRESH_STDOUT));
    await until("stream 1 still delivers its own output", () =>
      bodyFramesFor(h.core, 1, mark).includes(FRESH_STDOUT.toString("hex")),
    );

    assert.deepEqual(
      {
        upgrades: [...api.upgrades],
        forId1: controlFor(h.core, 1, mark),
        forId2: controlFor(h.core, 2, mark),
        inFlight: h.client.inFlightCount,
        streams: h.client.streamCount,
      },
      { upgrades: [`${EXEC_PATH}?command=sh`], forId1: [], forId2: [], inFlight: 1, streams: 1 },
      "a second record was taken for an id that already had one of the other kind",
    );
  } finally {
    await h.close();
    await api.close();
    await rm(kc.directory, { recursive: true, force: true });
  }
});

for (const kind of ["cancel", "strclose"] as const) {
  test(`a \`${kind}\` while the stream's upstream WebSocket is still in its handshake abandons the handshake and writes nothing for the forgotten id`, async () => {
    // Base: `close()` on a CONNECTING socket terminates it, `ws` reports
    // "WebSocket was closed before the connection was established" as an
    // error, and the agent answered core with `err` (EXEC_UPGRADE_UNREACHABLE)
    // for the id it had just forgotten — plus a "request 1 failed" line.
    const api = await fakeStreamApiserver({ holdUpgrade: true });
    const kc = await kubeconfigFor(api.url, ["      token: t"]);
    const h = await harness({ kubeconfig: kc.path });
    const warns = warnLines();
    try {
      await until("the collector has started", () => h.starts === 1);
      const mark = h.core.received.length;
      h.core.send({ t: "stropen", id: 1, path: EXEC_PATH, query: "command=sh", protocols: EXEC_PROTOCOLS });
      await until("the apiserver holds the upgrade (upstream CONNECTING)", () => api.upgrades.length === 1);
      h.core.send(kind === "cancel" ? { t: "cancel", id: 1 } : { t: "strclose", id: 1, code: 1000 });
      await handled(h.core, 13);
      // `ended`, not `socketsClosed`: the apiserver's upgraded socket is
      // half-open by Node's default, so the agent ending its side is what shows.
      await until("the agent abandoned the handshake", () => api.ended[0] === true);
      await settle();
      warns.restore();

      assert.deepEqual(
        {
          forId1: controlFor(h.core, 1, mark),
          failedLines: warns.lines.filter((line) => line.includes("request 1 failed")),
          streams: h.client.streamCount,
        },
        { forId1: [], failedLines: [], streams: 0 },
        `the agent spoke for a stream \`${kind}\`led in its handshake`,
      );
    } finally {
      warns.restore();
      await h.close();
      await api.close();
      await rm(kc.directory, { recursive: true, force: true });
    }
  });
}

test("a session drop while a stream's upstream is still in its handshake releases it without logging a failure nobody will hear about", async () => {
  // Base: the drop closed the CONNECTING upstream, `ws` reported it as an
  // error, and the agent logged "request 1 failed: EXEC_UPGRADE_UNREACHABLE
  // ... WebSocket was closed before the connection was established" — for a
  // stream the agent had torn down itself.
  const api = await fakeStreamApiserver({ holdUpgrade: true });
  const kc = await kubeconfigFor(api.url, ["      token: t"]);
  const h = await harness({ kubeconfig: kc.path });
  const warns = warnLines();
  try {
    await until("the collector has started", () => h.starts === 1);
    h.core.send({ t: "stropen", id: 1, path: EXEC_PATH, query: "command=sh", protocols: EXEC_PROTOCOLS });
    await until("the apiserver holds the upgrade", () => api.upgrades.length === 1);
    h.core.drop();
    await until("the agent reconnected", () => h.core.sessions === 2 && h.sink!.ready);
    await until("the drop abandoned the handshake", () => api.ended[0] === true);
    await settle();
    warns.restore();
    assert.deepEqual(warns.lines.filter((line) => line.includes("request 1 failed")), []);
  } finally {
    warns.restore();
    await h.close();
    await api.close();
    await rm(kc.directory, { recursive: true, force: true });
  }
});

test("after core's `strclose` of an open stream, the apiserver's late output and its close are not echoed for the forgotten id", async () => {
  // Base: `UpstreamStream.close()` does not stop reading, so a frame the
  // apiserver already had in flight still went out as a body frame for id 1,
  // and the upstream's close was echoed back as `strclose` — both for an id
  // core had forgotten.
  const api = await fakeStreamApiserver();
  const kc = await kubeconfigFor(api.url, ["      token: t"]);
  const h = await harness({ kubeconfig: kc.path });
  try {
    await until("the collector has started", () => h.starts === 1);
    h.core.send({ t: "stropen", id: 1, path: EXEC_PATH, query: "command=sh", protocols: EXEC_PROTOCOLS });
    await until("stream 1 is open", () => controlFor(h.core, 1).includes("strok"));
    const mark = h.core.received.length;
    h.core.send({ t: "strclose", id: 1, code: 1000 });
    await handled(h.core, 14);
    // The apiserver: one stdout frame already in flight, then its answer to
    // the close, then its side of the TCP connection.
    api.sockets[0]!.write(Buffer.concat([serverFrame(0x2, STALE_STDOUT), serverFrame(0x8, Buffer.from([0x03, 0xe8]))]));
    await until("the agent handled the late frame and the close", () => api.ended[0] === true);
    api.sockets[0]!.end();
    await until("the upstream socket is closed", () => api.socketsClosed >= 1);
    await settle();

    assert.deepEqual(
      { control: controlFor(h.core, 1, mark), bodies: bodyFramesFor(h.core, 1, mark) },
      { control: [], bodies: [] },
      "the agent wrote for a stream core had already closed",
    );
  } finally {
    await h.close();
    await api.close();
    await rm(kc.directory, { recursive: true, force: true });
  }
});

test("a second `welcome` on one session is ignored: the negotiated version stays, the sink stays on, the collector is not resumed again", async () => {
  // Base: every `welcome` was applied — a second one with `protocol: 4`
  // turned the sample sink off on a v5 session, and one with `protocol: 5`
  // ran the reconnect path (`collector resumed`, a flush) without a reconnect.
  const h = await harness();
  try {
    await until("the collector has started", () => h.starts === 1);
    const flushes = h.flushes;
    h.core.send({ t: "welcome", clusterId: "cluster-1", sessionId: "again", protocol: 5 });
    h.core.send({ t: "welcome", clusterId: "cluster-1", sessionId: "older", protocol: 4 });
    await handled(h.core, 15);
    await settle();
    assert.deepEqual(
      { protocol: h.client.protocolVersion, ready: h.sink!.ready, flushes: h.flushes },
      { protocol: 5, ready: true, flushes },
    );
  } finally {
    await h.close();
  }
});

test("once `stop()` has begun, a `req` that still arrives on the session is not applied", async () => {
  // Base: `stop()` aborted what it held, then awaited the collector with the
  // socket still open and read — a watch sent in that window reached the
  // apiserver (and answered `res`) after shutdown had begun.
  const api = await fakeApiserver((_req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.write("{}\n");
  });
  const kc = await kubeconfigFor(api.url, ["      token: t"]);
  let releaseStop: (() => void) | undefined;
  const stopGate = new Promise<void>((resolve) => {
    releaseStop = resolve;
  });
  const h = await harness({ kubeconfig: kc.path, collectorStop: () => stopGate });
  try {
    await until("the collector has started", () => h.starts === 1);
    const stopping = h.client.stop();
    await until("stop() is waiting on the collector", () => h.stops === 1);
    h.core.send({ t: "req", id: 5, method: "GET", path: "/api/v1/pods", query: "watch=true", headers: {}, hasBody: false });
    await settle();
    await settle();
    const seen = [...api.seen];
    const forId5 = controlFor(h.core, 5);
    releaseStop!();
    await stopping;
    assert.deepEqual({ seen, forId5 }, { seen: [], forId5: [] }, "a request was applied after shutdown began");
  } finally {
    releaseStop?.();
    await api.close();
    await h.core.close();
    await rm(kc.directory, { recursive: true, force: true });
  }
});

test("a new session's sink stays off until that session's own `welcome`: no sample frame reaches a peer that has not negotiated yet", async () => {
  // Not a base failure: base cleared an agent-wide protocol number on every
  // disconnect, and that clearing was the only thing between a reconnect and a
  // sample frame sent before the new peer's `welcome`. The number now lives on
  // the session, and this test is what goes red if that ever stops being so.
  process.env.KUBECONFIG = await kubeconfig();
  const server = new WebSocketServer({ host: "127.0.0.1", port: 0 });
  const sockets: CoreSocket[] = [];
  const received: { session: number; control?: ControlMessage }[] = [];
  const welcome = (n: number): string =>
    serializeControlMessage({ t: "welcome", clusterId: "cluster-1", sessionId: `session-${n}`, protocol: 5 });
  server.on("connection", (connection) => {
    const session = sockets.push(connection);
    connection.on("message", (data, isBinary) => {
      received.push(isBinary ? { session } : { session, control: parseControlMessage(data.toString()) });
    });
    // Session 2's `welcome` is held back until the test sends it.
    if (session === 1) connection.send(welcome(1));
  });
  await new Promise<void>((resolve) => server.once("listening", resolve));
  const { port } = server.address() as AddressInfo;
  let sink: SampleSink | undefined;
  const client = new TunnelClient(
    {
      coreUrl: `ws://127.0.0.1:${port}/tunnel`,
      clusterId: "cluster-1",
      token: "agent-token",
      kubeMode: "kubeconfig",
      reconnectMinMs: 10,
      reconnectMaxMs: 50,
      kubeletInsecureTls: false,
      metricsEnabled: true,
    },
    {
      createCollector: async (context) => {
        sink = context.sink;
        return { start: () => {}, stop: async () => {}, queuedFrames: 0, flush: () => {} };
      },
    },
  );
  try {
    await client.start();
    await until("session 1 is ready for samples", () => sink?.ready === true);
    sockets[0]!.terminate();
    await until("session 2 sent its hello", () =>
      received.some((r) => r.session === 2 && r.control?.t === "hello"),
    );
    const pods = [podEntity("web-1")];
    const beforeWelcome = {
      ready: sink!.ready,
      accepted: [
        sink!.push(frameOf(pods, START_MS, "cpu.cores")),
        sink!.push(frameOf(pods, START_MS + PERIOD_MS, "cpu.cores")),
      ],
    };
    await settle();
    const samplesBeforeWelcome = received.filter((r) => r.session === 2 && r.control?.t === "sample").length;

    sockets[1]!.send(welcome(2));
    await until("session 2 is ready after its own welcome", () => sink!.ready);
    sink!.push(frameOf(pods, START_MS + 2 * PERIOD_MS, "cpu.cores"));
    sink!.push(frameOf(pods, START_MS + 3 * PERIOD_MS, "cpu.cores"));
    await until("session 2 received a sample", () =>
      received.some((r) => r.session === 2 && r.control?.t === "sample"),
    );

    assert.deepEqual(
      { ...beforeWelcome, samplesBeforeWelcome },
      { ready: false, accepted: [false, false], samplesBeforeWelcome: 0 },
      "the sink took frames for a session whose peer had not sent `welcome`",
    );
  } finally {
    await client.stop();
    await new Promise<void>((resolve) => {
      for (const socket of server.clients) socket.terminate();
      server.close(() => resolve());
    });
  }
});

// ─── Bounded waits and the one shutdown (I5, I7, I9) ─────────────────────────

test("a core address that accepts TCP and never answers the upgrade is abandoned after the handshake deadline, and the agent tries again", async () => {
  // Base: one connection, CONNECTING forever — no log line, no reconnect:
  // `ws` sets no handshake deadline and the liveness check starts on 'open'.
  process.env.KUBECONFIG = await kubeconfig();
  let connections = 0;
  const stalled = createNetServer((socket) => {
    connections += 1;
    socket.on("data", () => {});
    socket.on("error", () => {});
  });
  await new Promise<void>((resolve) => stalled.listen(0, "127.0.0.1", resolve));
  const { port } = stalled.address() as AddressInfo;
  const client = new TunnelClient({
    coreUrl: `ws://127.0.0.1:${port}/tunnel`,
    clusterId: "cluster-1",
    token: "agent-token",
    kubeMode: "kubeconfig",
    reconnectMinMs: 10,
    reconnectMaxMs: 50,
    kubeletInsecureTls: false,
    metricsEnabled: false,
    handshakeTimeoutMs: 100,
  });
  const originalError = console.error;
  const lines: string[] = [];
  console.error = (...args: unknown[]) => void lines.push(args.join(" "));
  try {
    await client.start();
    await until("the agent gave up on the stalled handshake and connected again", () => connections >= 2);
    assert.ok(
      lines.some((line) => line.includes("[agent] connection error:")),
      `the abandoned attempt left no line: ${JSON.stringify(lines)}`,
    );
  } finally {
    console.error = originalError;
    await client.stop();
    await new Promise<void>((resolve) => stalled.close(() => resolve()));
  }
});

/** An apiserver whose `/version` never answers; every other path is a 404. Counts the `/version` requests it saw close. */
async function silentVersionApiserver(): Promise<{
  readonly url: string;
  readonly held: number;
  readonly closed: number;
  close(): Promise<void>;
}> {
  let held = 0;
  let closed = 0;
  const server = createHttpServer((req, res) => {
    if (req.url === "/version") {
      held += 1;
      res.on("close", () => {
        closed += 1;
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    get held() {
      return held;
    },
    get closed() {
      return closed;
    },
    close: () =>
      new Promise<void>((resolve) => {
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

test("a `/version` that does not answer holds `hello` back only until the read's deadline: `hello` then goes without kubernetesVersion", async () => {
  // Base: `hello` waited for undici's own 300 s header timeout, and core
  // refuses every stream until `hello` arrives.
  const api = await silentVersionApiserver();
  const kc = await kubeconfigFor(api.url, ["      token: t"]);
  const warns = warnLines();
  let h: Harness | undefined;
  try {
    h = await harness({ kubeconfig: kc.path, config: { versionReadTimeoutMs: 100 } });
    const live = h;
    await until("hello arrived", () => helloSent(live.core));
    warns.restore();
    const hello = live.core.received.find((r) => r.control?.t === "hello")!.control as HelloMessage;
    assert.equal(hello.kubernetesVersion, undefined);
    assert.ok(
      // Nothing was ever read, so there is no last known version to fall back
      // on: the field stays absent, and the line says so.
      warns.lines.some((line) =>
        line.includes("identity or apiserver /version did not answer within 100 ms; hello is sent without kubernetesVersion"),
      ),
      JSON.stringify(warns.lines),
    );
  } finally {
    warns.restore();
    await api.close();
    await h?.close();
    await rm(kc.directory, { recursive: true, force: true });
  }
});

test("a `/version` read that runs past its deadline sends the version the agent last read, not nothing: the cluster card keeps its version across the reconnect", async () => {
  // Base (577c1c4): the second session's `hello` went without
  // kubernetesVersion, and core — which fills the version from `hello` alone —
  // showed the cluster as "unavailable" for that whole session. Measured by
  // the independent tester per session: ["v1.30.0", null, "v1.30.0"].
  let versionReads = 0;
  const api = createHttpServer((req, res) => {
    if (req.url === "/version") {
      versionReads += 1;
      // The first read answers; every later one is held, as an apiserver (or
      // a credential plugin) that outruns the deadline on a reconnect.
      if (versionReads === 1) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ gitVersion: "v1.30.0" }));
      }
      return;
    }
    res.writeHead(404);
    res.end();
  });
  await new Promise<void>((resolve) => api.listen(0, "127.0.0.1", resolve));
  const { port } = api.address() as AddressInfo;
  const kc = await kubeconfigFor(`http://127.0.0.1:${port}`, ["      token: t"]);
  const warns = warnLines();
  let h: Harness | undefined;
  try {
    h = await harness({ kubeconfig: kc.path, config: { versionReadTimeoutMs: 100 } });
    const live = h;
    const hellos = (): HelloMessage[] =>
      live.core.received.filter((r) => r.control?.t === "hello").map((r) => r.control as HelloMessage);
    await until("session 1's hello arrived", () => hellos().length === 1);
    live.core.drop();
    await until("session 2's hello arrived", () => hellos().length === 2);
    warns.restore();
    assert.deepEqual(
      hellos().map((hello) => hello.kubernetesVersion),
      ["v1.30.0", "v1.30.0"],
      "a session whose /version read outran its deadline lost the cluster's version",
    );
    assert.ok(
      warns.lines.some((line) =>
        line.includes("identity or apiserver /version did not answer within 100 ms; hello is sent with the last known kubernetesVersion v1.30.0"),
      ),
      JSON.stringify(warns.lines),
    );
  } finally {
    warns.restore();
    await new Promise<void>((resolve) => {
      api.closeAllConnections();
      api.close(() => resolve());
    });
    await h?.close();
    await rm(kc.directory, { recursive: true, force: true });
  }
});

test("a session that drops while its `/version` read is waiting abandons the read: the apiserver sees the request close", async () => {
  // Base: the read was not tied to its session; it stayed open on the
  // apiserver until undici's 300 s timeout, past the session it was for.
  const api = await silentVersionApiserver();
  const kc = await kubeconfigFor(api.url, ["      token: t"]);
  let h: Harness | undefined;
  try {
    h = await harness({ kubeconfig: kc.path, config: { versionReadTimeoutMs: 60_000 } });
    const live = h;
    await until("session 1's /version read is held", () => api.held === 1);
    live.core.drop();
    await until("the apiserver saw session 1's /version request close", () => api.closed >= 1);
  } finally {
    await api.close();
    await h?.close();
    await rm(kc.directory, { recursive: true, force: true });
  }
});

test("`stop()` returns while a `/version` read is still waiting on the apiserver", async () => {
  // Base: `target.close()` (undici's graceful `Agent.close()`) waited for the
  // read nobody had aborted.
  const api = await silentVersionApiserver();
  const kc = await kubeconfigFor(api.url, ["      token: t"]);
  let h: Harness | undefined;
  try {
    h = await harness({ kubeconfig: kc.path, config: { versionReadTimeoutMs: 60_000 } });
    const live = h;
    await until("the /version read is held", () => api.held === 1);
    let finished = false;
    const stopping = live.client.stop().then(() => {
      finished = true;
    });
    let timedOut = false;
    await until("stop() returned", () => finished).catch(() => {
      timedOut = true;
    });
    assert.equal(timedOut, false, "stop() waited on a /version read");
    await stopping;
  } finally {
    await api.close();
    await h?.core.close();
    await rm(kc.directory, { recursive: true, force: true });
  }
});

/**
 * Calls `then` in a microtask right after the agent logs its "connection
 * closed" line — i.e. right after its 'close' handler has run to its end and
 * scheduled the reconnect, and before any timer (the backoff included) can
 * fire. An event barrier, not a duration: the window it opens is exactly
 * "the reconnect is pending".
 */
function onceConnectionClosed(then: () => void): { restore(): void } {
  const original = console.warn;
  let fired = false;
  console.warn = (...args: unknown[]) => {
    original(...args);
    if (!fired && String(args[0]).startsWith("[agent] connection closed")) {
      fired = true;
      queueMicrotask(then);
    }
  };
  return {
    restore() {
      console.warn = original;
    },
  };
}

test("`stop()` is one shutdown: a second and a third call return the same promise and none of them throws — and a stop during the reconnect backoff opens no further connection", async () => {
  // Base: each call ran the whole body again, and the second `target.close()`
  // is rejected by undici (`UND_ERR_DESTROYED`) — `index.ts` reaches it with
  // SIGTERM followed by SIGINT.
  //
  // The stop is made while the reconnect is PENDING: after the agent has seen
  // the drop and scheduled its next attempt (corrected 12.10.2026 after the
  // independent tester's review — the first version stopped right after
  // `drop()`, before the agent had seen the close, so no reconnect was pending
  // yet and the backoff path was never on trial; that ordering is the next
  // test).
  const h = await harness();
  let calls: [Promise<void>, Promise<void>] | undefined;
  const barrier = onceConnectionClosed(() => {
    calls = [h.client.stop(), h.client.stop()];
  });
  try {
    await until("the collector has started", () => h.starts === 1);
    h.core.drop();
    await until("stop() was called while the reconnect was pending", () => calls !== undefined);
    const [first, second] = calls!;
    await Promise.all([first, second]);
    const third = h.client.stop();
    await third;
    await settle();
    assert.deepEqual(
      { sameSecond: first === second, sameThird: first === third, sessions: h.core.sessions, stops: h.stops },
      { sameSecond: true, sameThird: true, sessions: 1, stops: 1 },
    );
  } finally {
    barrier.restore();
    await h.core.close();
  }
});

test("a stop made before the agent has even seen the drop opens no further connection either", async () => {
  // The other ordering: `stop()` runs first, the socket's 'close' arrives
  // after it, and the close handler must not schedule (or the scheduled
  // attempt must not open) a connection for a client that has stopped.
  const h = await harness();
  try {
    await until("the collector has started", () => h.starts === 1);
    h.core.drop();
    await h.client.stop();
    await settle();
    assert.equal(h.core.sessions, 1);
  } finally {
    await h.core.close();
  }
});

test("`protocolVersion` is 0 between sessions: the number belongs to the session that negotiated it", async () => {
  // Read in the gap between the old session's 'close' and the next
  // connection, where the client's last session is the ended one.
  const h = await harness();
  let between: number | undefined;
  const barrier = onceConnectionClosed(() => {
    between = h.client.protocolVersion;
  });
  try {
    await until("the collector has started", () => h.starts === 1);
    assert.equal(h.client.protocolVersion, 5);
    h.core.drop();
    await until("the gap between sessions was observed", () => between !== undefined);
    await until("the next session negotiated", () => h.core.sessions === 2 && h.client.protocolVersion === 5);
    assert.equal(between, 0, "an ended session's negotiated version answered for the agent");
  } finally {
    barrier.restore();
    await h.close();
  }
});

test("a session that ends while its `hello` is still waiting on `/version` says so, and sends no `hello`", async () => {
  const api = await silentVersionApiserver();
  const kc = await kubeconfigFor(api.url, ["      token: t"]);
  const warns = warnLines();
  let h: Harness | undefined;
  try {
    h = await harness({ kubeconfig: kc.path, config: { versionReadTimeoutMs: 60_000 } });
    const live = h;
    await until("session 1's /version read is held", () => api.held === 1);
    live.core.drop();
    await until("the agent logged the hello it did not send", () =>
      warns.lines.some((line) => line.includes("session closed before its hello was sent; not sending it")),
    );
    warns.restore();
    assert.equal(helloSent(live.core), false);
  } finally {
    warns.restore();
    await api.close();
    await h?.close();
    await rm(kc.directory, { recursive: true, force: true });
  }
});

/** The first frame a client wrote: opcode and unmasked payload (client frames are always masked, RFC 6455 §5.3). */
function firstClientFrame(bytes: Buffer): { readonly opcode: number; readonly payload: Buffer } | undefined {
  if (bytes.byteLength < 6) return undefined;
  const opcode = bytes[0]! & 0x0f;
  const length = bytes[1]! & 0x7f;
  assert.ok(length < 126, "a close frame payload is at most 125 bytes");
  if (bytes.byteLength < 6 + length) return undefined;
  const mask = bytes.subarray(2, 6);
  const payload = Buffer.from(bytes.subarray(6, 6 + length).map((byte, index) => byte ^ mask[index % 4]!));
  return { opcode, payload };
}

test("a `strclose` whose code a WebSocket may not send, or whose reason does not fit a close frame, closes the stream instead of crashing the agent", async () => {
  // Base: `ws.close(1005)` threw a TypeError inside the tunnel's message
  // handler — an uncaught exception, i.e. the agent process gone. A reason
  // over 123 bytes throws a RangeError the same way.
  const api = await fakeStreamApiserver();
  const kc = await kubeconfigFor(api.url, ["      token: t"]);
  const h = await harness({ kubeconfig: kc.path });
  try {
    await until("the collector has started", () => h.starts === 1);
    h.core.send({ t: "stropen", id: 1, path: EXEC_PATH, query: "command=sh", protocols: EXEC_PROTOCOLS });
    await until("stream 1 is open", () => controlFor(h.core, 1).includes("strok"));
    // 181 bytes: "a" and sixty 3-byte characters. The cut at 123 falls inside
    // the 41st character, so the reason must end after the 40th (121 bytes).
    const reason = `a${"\u20ac".repeat(60)}`;
    h.core.send({ t: "strclose", id: 1, code: 1005, reason });
    await until("the apiserver received the agent's close frame", () => firstClientFrame(api.received[0]!) !== undefined);
    await handled(h.core, 16);

    const frame = firstClientFrame(api.received[0]!)!;
    const sentReason = frame.payload.subarray(2);
    assert.deepEqual(
      {
        opcode: frame.opcode,
        code: frame.payload.readUInt16BE(0),
        reasonBytes: sentReason.byteLength,
        reason: sentReason.toString("utf8"),
        streams: h.client.streamCount,
      },
      { opcode: 0x8, code: 1000, reasonBytes: 121, reason: `a${"\u20ac".repeat(40)}`, streams: 0 },
    );
  } finally {
    await h.close();
    await api.close();
    await rm(kc.directory, { recursive: true, force: true });
  }
});

// Negative probe (2026-12-15, repeated 2026-12-16 with the encoded-slash case):
// with the `upstreamTargetProblem` line removed from `isAllowedPath`, this test exits 1 (the declined targets reached the
// fake apiserver and no PATH_NOT_ALLOWED came back); restored, it exits 0.
test("a request or stream whose target the URL parser would rewrite is declined with PATH_NOT_ALLOWED and never reaches the apiserver; a well-formed one goes out byte for byte", async () => {
  const api = await fakeApiserver((_req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end("{}");
  });
  const kc = await kubeconfigFor(api.url, ["      token: t"]);
  const h = await harness({ kubeconfig: kc.path, metricsEnabled: false });
  const failureOfId = (id: number): unknown => {
    for (const entry of h.core.received) {
      const m = entry.control;
      if (m && m.t === "err" && m.id === id) return m.code;
    }
    return undefined;
  };
  try {
    await until("the agent said hello", () => helloSent(h.core));
    const declined: Array<[string, string | undefined]> = [
      ["/api/v1/nodes/node-1#x", "y=2"],
      ["/api/v1/namespaces/default/configmaps/cm-1?", "y=2"],
      ["/api/v1/namespaces/default/configmaps/%2e%2e", undefined],
      ["/api/v1/nodes/node-1", "x=1#&y=2"],
      ["/api/v1/namespaces/default/configmaps/a%2Fb", undefined],
    ];
    let id = 10;
    for (const [path, query] of declined) {
      id += 1;
      h.core.send({ t: "req", id, method: "PATCH", path, ...(query ? { query } : {}), headers: {}, hasBody: false });
      const current = id;
      await until(`request ${current} was answered`, () => failureOfId(current) !== undefined);
      assert.equal(failureOfId(current), "PATH_NOT_ALLOWED", path);
    }
    id += 1;
    h.core.send({ t: "stropen", id, path: "/api/v1/namespaces/default/pods/web#/exec", query: "stdin=1", protocols: ["v5.channel.k8s.io"] } as never);
    const streamId = id;
    await until("the stream was answered", () => failureOfId(streamId) !== undefined);
    assert.equal(failureOfId(streamId), "PATH_NOT_ALLOWED");
    assert.deepEqual(api.seen, [], "a declined target reached the apiserver");

    id += 1;
    const legit = "/apis/rbac.authorization.k8s.io/v1/clusterroles/name%23with%3Fencoded";
    h.core.send({ t: "req", id, method: "GET", path: legit, query: "y=2", headers: {}, hasBody: false });
    await until("the well-formed request reached the apiserver", () => api.seen.length > 0);
    assert.deepEqual(api.seen, [`GET ${legit}?y=2`]);
  } finally {
    await h.close();
    await api.close();
    await rm(kc.directory, { recursive: true, force: true });
  }
});

/**
 * An apiserver end that keeps every byte the agent writes on any connection and
 * reads back the request targets from those bytes, upgrades included.
 */
async function byteRecordingApiserver(): Promise<{
  readonly url: string;
  /** Request targets other than `/version`, read from the raw bytes, in arrival order. */
  targets(): string[];
  /** Every raw byte the agent wrote, all connections concatenated in arrival order. */
  bytes(): Buffer;
  close(): Promise<void>;
}> {
  const chunks: Buffer[] = [];
  const upgraded: Duplex[] = [];
  const server = createHttpServer((req, res) => {
    res.writeHead(200, { "content-type": "application/json" });
    res.end(req.url === "/version" ? JSON.stringify({ gitVersion: "v1.31.0" }) : "{}");
  });
  server.on("connection", (socket) => {
    socket.on("data", (chunk: Buffer) => chunks.push(Buffer.from(chunk)));
  });
  server.on("upgrade", (_req: IncomingMessage, socket: Duplex) => {
    upgraded.push(socket);
    socket.on("error", () => {});
    socket.end("HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address() as AddressInfo;
  const bytes = (): Buffer => Buffer.concat(chunks);
  return {
    url: `http://127.0.0.1:${port}`,
    bytes,
    targets: () =>
      [...bytes().toString("latin1").matchAll(/^[A-Z]+ (\S+) HTTP\/1\.1\r$/gm)]
        .map((match) => match[1]!)
        .filter((target) => target !== "/version"),
    close: () =>
      new Promise<void>((resolve) => {
        for (const socket of upgraded) socket.destroy();
        server.closeAllConnections();
        server.close(() => resolve());
      }),
  };
}

// Negative probe (2026-12-17): with only the decoded-control line for the path
// removed from `upstreamTargetProblem`, this test exits 1 (the `%00` targets were
// written to the apiserver); with only the one for the query removed, it exits 1
// (`Background%00` was written). Restored, 0.
test("a request or stream whose target decodes to a control character is declined with PATH_NOT_ALLOWED and no byte of it reaches the apiserver; well-formed ones go out byte for byte", async () => {
  const api = await byteRecordingApiserver();
  const kc = await kubeconfigFor(api.url, ["      token: t"]);
  const h = await harness({ kubeconfig: kc.path, metricsEnabled: false });
  const failureOfId = (id: number): unknown => {
    for (const entry of h.core.received) {
      const m = entry.control;
      if (m && m.t === "err" && m.id === id) return m.code;
    }
    return undefined;
  };
  try {
    await until("the agent said hello", () => helloSent(h.core));
    const requests: Array<[string, string, string | undefined]> = [
      ["DELETE", "/api/v1/namespaces/default/configmaps/feda2%00baska-nesne", undefined],
      ["DELETE", "/api/v1/namespaces/kube-system%00", undefined],
      ["GET", "/api/v1/namespaces/default/secrets/x%C2%85", undefined],
      ["DELETE", "/api/v1/namespaces/default/configmaps/cm-1", "propagationPolicy=Background%00"],
      ["GET", "/api/v1/pods", "labelSelector=a%C2%85"],
    ];
    let id = 10;
    for (const [method, path, query] of requests) {
      id += 1;
      h.core.send({ t: "req", id, method, path, ...(query ? { query } : {}), headers: {}, hasBody: false });
      const current = id;
      await until(`request ${current} was answered`, () => failureOfId(current) !== undefined);
      assert.equal(failureOfId(current), "PATH_NOT_ALLOWED", `${path}?${query ?? ""}`);
    }
    const streams: Array<[string, string]> = [
      [`${EXEC_PATH}%00`, "command=sh&stdin=1"],
      [EXEC_PATH, "command=sh%00&stdin=1"],
      ["/api/v1/namespaces/default/pods/x%7f/portforward", "ports=8080"],
    ];
    for (const [path, query] of streams) {
      id += 1;
      h.core.send({ t: "stropen", id, path, query, protocols: EXEC_PROTOCOLS } as never);
      const current = id;
      await until(`stream ${current} was answered`, () => failureOfId(current) !== undefined);
      assert.equal(failureOfId(current), "PATH_NOT_ALLOWED", `${path}?${query}`);
    }
    assert.deepEqual(api.targets(), [], "a declined target reached the apiserver");
    for (const marker of ["%00", "%C2%85", "%7f"]) {
      assert.ok(!api.bytes().includes(marker), `${marker} was written to the apiserver`);
    }

    const legitRequests: Array<[string, string]> = [
      ["/apis/rbac.authorization.k8s.io/v1/clusterroles/yol%20a-%C3%A7", "dryRun=All"],
      ["/apis/rbac.authorization.k8s.io/v1/clusterroles/system:controller:job-controller", "fieldManager=kubectl-patch"],
      ["/api/v1/pods", "labelSelector=app+in+(a,+b)&continue=eyJ2IjoxfQ%3D%3D"],
      ["/api/v1/namespaces/monitoring/services/http:prometheus:9090/proxy/api/v1/query_range", "query=up&step=15"],
    ];
    for (const [path, query] of legitRequests) {
      id += 1;
      h.core.send({ t: "req", id, method: "GET", path, query, headers: {}, hasBody: false });
    }
    await until("the well-formed requests reached the apiserver", () => api.targets().length >= legitRequests.length);
    id += 1;
    const legitStream = "command=%2Fbin%2Fsh&command=-c&command=ls%20-la&stdin=1&stdout=1";
    h.core.send({ t: "stropen", id, path: EXEC_PATH, query: legitStream, protocols: EXEC_PROTOCOLS } as never);
    await until("the well-formed stream reached the apiserver", () => api.targets().length > legitRequests.length);
    assert.deepEqual(
      [...api.targets()].sort(),
      [...legitRequests.map(([path, query]) => `${path}?${query}`), `${EXEC_PATH}?${legitStream}`].sort(),
    );
  } finally {
    await h.close();
    await api.close();
    await rm(kc.directory, { recursive: true, force: true });
  }
});
