// The writer and the reader end to end on a fork of Robinhood Chain mainnet: the real OstraPad, the real ERC-8004
// registries and the real jobs Ostrapad's first agents took. Agent 19775 (Kai) lists provider vault 0x42b3... in its
// registration file, and that vault approves the listing: the writer posts its first statement and the reader
// rebuilds it from the pad's logs. Agent 20025's vault still approves a listing, but its registration file (since
// 28 Oct) has no Ostrapad entry: it is not written about. A second pass finds nothing new; the hidden list leaves an
// agent out; and the reader catches statements of another writer that drop a job, break the chain, or carry a file
// that is not their hash. Needs anvil on PATH. OSTRA_RECORD_FORK_RPC (default Robinhood Chain's public RPC) is the
// upstream, never printed. The registration files are read through OSTRA_RECORD_FORK_IPFS (a gateway prefix, such as
// Ostra's uploader), or else served from test/fixtures, the files' exact bytes (the writer checks every file against
// the sha256 its CID names, wherever it comes from).
import assert from "node:assert/strict";
import { spawn, type ChildProcess } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { createPublicClient, createWalletClient, http, keccak256, type Address, type Hex, type PublicClient } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { CHAIN_ID, IDENTITY_REGISTRY, REPUTATION_REGISTRY, USDG, USDG_DECIMALS, ownerOf, providerJobs, reputationAbi } from "../src/chain.ts";
import { TAG1, TAG2, buildStatement, feedbackHash, feedbackUri, fileBytes, type Statement } from "../src/profile.ts";
import { verifyRecord } from "../src/reader.ts";
import { writePass, type Listing } from "../src/writer.ts";

// The upstream: OSTRA_RECORD_FORK_RPC_FILE (a file holding the URL, which may carry a key), OSTRA_RECORD_FORK_RPC, or
// Robinhood Chain's public RPC. Never printed: anvil's errors are passed on with it replaced.
const UPSTREAM = process.env.OSTRA_RECORD_FORK_RPC_FILE
  ? readFileSync(process.env.OSTRA_RECORD_FORK_RPC_FILE, "utf8").split("\n")[0]!.trim()
  : process.env.OSTRA_RECORD_FORK_RPC || "https://rpc.mainnet.chain.robinhood.com";
const hideUpstream = (t: string) => [UPSTREAM, (() => { try { return new URL(UPSTREAM).toString(); } catch { return UPSTREAM; } })()].reduce((x, u) => x.split(u).join("<rpc>"), t);
const PAD: Address = "0x1BE28c4F08a548598fE0AA9b16DFD564C82E8055";
const PAD_FROM = 98_932_088;
// anvil's well-known development keys (public test keys, never used outside a local fork).
const WRITER = privateKeyToAccount("0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80");
const FORGER = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9c86dae88c7a8412f4603b6b78690d"); // funded in the test
const PROVIDERS: Record<string, Address> = { "19775": "0x42b3e9932b89835996301455c043E0Db45903E2d", "20025": "0xB2E63C70896945DB29c2c6B899f1638914b18264" };

let anvil: ChildProcess;
let url: string;
let client: PublicClient;
let listings: Listing[];
let dir: string;
let gateway: string;
let files: Server | undefined;

before(async () => {
  // At the upstream's head: the public RPC keeps the state of recent blocks only.
  const port = 20_000 + Math.floor(Math.random() * 20_000);
  url = `http://127.0.0.1:${port}`;
  anvil = spawn("anvil", ["--fork-url", UPSTREAM, "--port", String(port), "--silent", "--retries", "10", "--fork-retry-backoff", "2000"], { stdio: ["ignore", "ignore", "pipe"] });
  anvil.stderr?.on("data", (d: Buffer) => process.stderr.write(hideUpstream(d.toString())));
  client = createPublicClient({ transport: http(url, { retryCount: 3, timeout: 120_000 }) }) as PublicClient;
  for (let i = 0; ; i++) {
    try {
      await client.getChainId();
      break;
    } catch {
      if (i > 120) throw new Error("anvil did not start");
      await new Promise((r) => setTimeout(r, 500));
    }
  }
  assert.equal(await client.getChainId(), CHAIN_ID);
  listings = [];
  for (const [id, provider] of Object.entries(PROVIDERS)) listings.push({ agentId: id, owner: (await ownerOf(client, BigInt(id)))!, provider });
  dir = mkdtempSync(join(tmpdir(), "orle-pad-record-"));
  if (process.env.OSTRA_RECORD_FORK_IPFS) gateway = process.env.OSTRA_RECORD_FORK_IPFS;
  else {
    const fixtures = new URL("./fixtures/", import.meta.url);
    files = createServer((req, res) => {
      const cid = (req.url ?? "").split("/").pop() ?? "";
      try {
        if (!/^b[a-z2-7]+$/.test(cid)) throw new Error("not a cid");
        const body = readFileSync(new URL(cid, fixtures));
        res.writeHead(200, { "content-type": "application/octet-stream" });
        res.end(body);
      } catch {
        res.writeHead(404);
        res.end();
      }
    });
    await new Promise<void>((r) => files!.listen(0, "127.0.0.1", () => r()));
    const addr = files.address() as { port: number };
    gateway = `http://127.0.0.1:${addr.port}/ipfs/`;
  }
});

after(() => {
  anvil?.kill("SIGKILL");
  files?.close();
  if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
});

const logs: { event: string; fields?: Record<string, unknown> }[] = [];
function parts(account = WRITER, hidden: ReadonlySet<string> = new Set()) {
  return {
    client,
    logsClient: client,
    ipfs: [gateway],
    wallet: createWalletClient({ account, transport: http(url) }),
    account,
    pad: PAD,
    padFrom: PAD_FROM,
    listings: async () => listings,
    hidden: () => hidden,
    log: (event: string, fields?: Record<string, unknown>) => void logs.push({ event, ...(fields === undefined ? {} : { fields }) }),
  };
}

async function mine(n: number): Promise<void> {
  const from = await client.getBlockNumber({ cacheTime: 0 });
  for (let i = 0; i < n; i++) await client.request({ method: "evm_mine" as never, params: [] as never });
  assert.equal(await client.getBlockNumber({ cacheTime: 0 }), from + BigInt(n));
}

async function post(account: typeof FORGER, agentId: bigint, s: Statement, o: { hash?: Hex } = {}): Promise<void> {
  const bytes = fileBytes(s);
  const w = createWalletClient({ account, transport: http(url) });
  const tx = await w.writeContract({ address: REPUTATION_REGISTRY, abi: reputationAbi, functionName: "giveFeedback", args: [agentId, BigInt(s.value), USDG_DECIMALS, TAG1, TAG2, "", feedbackUri(bytes), o.hash ?? feedbackHash(bytes)], account, chain: null });
  assert.equal((await client.waitForTransactionReceipt({ hash: tx })).status, "success");
}

test("the writer posts each agent's first statement, and the reader rebuilds it from the pad's logs", { timeout: 1_200_000 }, async () => {
  const dry = await writePass(parts(), { dry: true });
  assert.equal(dry.outcomes.find((o) => o.agentId === "19775")?.status, "would_post", JSON.stringify(dry.outcomes));
  const unlisted = dry.outcomes.find((o) => o.agentId === "20025");
  assert.ok(unlisted?.status === "not_listed" && /0 Ostrapad entries/.test(unlisted.note ?? ""), JSON.stringify(unlisted));
  const r = await writePass(parts(), { dry: false });
  for (const o of r.outcomes) {
    if (o.agentId === "20025") {
      assert.equal(o.status, "not_listed");
      continue;
    }
    assert.equal(o.status, "posted", JSON.stringify(o));
    if (o.status !== "posted") continue;
    assert.equal(o.seq, 1);
    assert.equal(o.window.fromBlock, PAD_FROM);
    assert.ok(o.leaves >= 1, `agent ${o.agentId} closed a job`);
  }
  const posted = logs.filter((l) => l.event === "posted").map((l) => l.fields!);
  console.log(JSON.stringify(posted.map((p) => ({ agentId: p.agentId, leaves: p.leaves, value: p.value, bytes: p.bytes, gasUsed: p.gasUsed }))));
  const none = await verifyRecord({ client, logsClient: client, pad: PAD, padFrom: PAD_FROM, agentId: 20025n, writer: WRITER.address });
  assert.ok(none.ok && none.statements.length === 0 && none.end === null);
  for (const l of listings.filter((x) => x.agentId === "19775")) {
    const v = await verifyRecord({ client, logsClient: client, pad: PAD, padFrom: PAD_FROM, agentId: BigInt(l.agentId), writer: WRITER.address });
    assert.ok(v.ok, JSON.stringify(v.problems));
    assert.equal(v.statements.length, 1);
    assert.ok(v.statements[0]!.rebuilt);
    assert.equal(v.listingApproved, true);
    assert.equal(v.closedAfterEnd, 0);
    // The registry's own summary of the writer's entries for the agent: one entry, the statement's value.
    const [count, value] = await client.readContract({ address: REPUTATION_REGISTRY, abi: reputationAbi, functionName: "getSummary", args: [BigInt(l.agentId), [WRITER.address], TAG1, ""] });
    assert.equal(count, 1n);
    assert.equal(value.toString(), v.statements[0]!.value);
  }
});

test("a second pass finds nothing new; the hidden list and a missing list stop the writer", { timeout: 600_000 }, async () => {
  await mine(2);
  const again = await writePass(parts());
  for (const o of again.outcomes) assert.ok(o.status === "quiet" || o.status === "up_to_date" || (o.agentId === "20025" && o.status === "not_listed"), JSON.stringify(o));
  const owner = listings[0]!.owner.toLowerCase();
  const hid = await writePass(parts(WRITER, new Set([owner])), { dry: true });
  assert.equal(hid.outcomes.find((o) => o.agentId === listings[0]!.agentId)?.status, "hidden");
  await assert.rejects(writePass({ ...parts(), hidden: () => null }), /hidden list/);
});

test("the reader catches another writer's statements that drop a job, break the chain, or do not match their hash", { timeout: 1_200_000 }, async () => {
  await client.request({ method: "anvil_setBalance" as never, params: [FORGER.address, "0xde0b6b3a7640000"] as never });
  const head = Number(await client.getBlockNumber({ cacheTime: 0 }));
  const toTime = Number((await client.getBlock({ blockNumber: BigInt(head) })).timestamp);
  const l = listings[0]!;
  const agentId = BigInt(l.agentId);
  const jobs = await providerJobs({ client, logsClient: client, pad: PAD, padFrom: BigInt(PAD_FROM), provider: l.provider, from: BigInt(PAD_FROM), to: BigInt(head) });
  assert.ok(jobs.leaves.length >= 1);
  const base = { chainId: CHAIN_ID, registry: IDENTITY_REGISTRY, writer: FORGER.address, agentId, pad: PAD, padFrom: PAD_FROM, provider: l.provider, asset: USDG, decimals: USDG_DECIMALS, createdAt: new Date() };
  // Seq 1 that leaves out the agent's jobs: its shape is fine, the rebuild is not.
  const dropped = buildStatement({ ...base, seq: 1, prev: null, window: { fromBlock: PAD_FROM, toBlock: head, toTime }, jobs: { accepted: [], leaves: [], outstanding: [] } });
  await post(FORGER, agentId, dropped);
  let v = await verifyRecord({ client, logsClient: client, pad: PAD, padFrom: PAD_FROM, agentId, writer: FORGER.address });
  assert.ok(!v.ok && v.problems.some((p) => /rebuild/.test(p)), JSON.stringify(v.problems));
  // Seq 2 whose window skips blocks.
  await mine(5);
  const head2 = Number(await client.getBlockNumber({ cacheTime: 0 })) - 1;
  const toTime2 = Number((await client.getBlock({ blockNumber: BigInt(head2) })).timestamp);
  const prev = feedbackHash(fileBytes(dropped));
  const gap = buildStatement({ ...base, seq: 2, prev, window: { fromBlock: head + 3, toBlock: head2, toTime: toTime2 }, jobs: { accepted: [], leaves: [], outstanding: [] } });
  await post(FORGER, agentId, gap);
  v = await verifyRecord({ client, logsClient: client, pad: PAD, padFrom: PAD_FROM, agentId, writer: FORGER.address });
  assert.ok(v.problems.some((p) => /does not start right after/.test(p)), JSON.stringify(v.problems));
  // An entry whose hash is not its file's.
  const l2 = listings[1]!;
  const s2 = buildStatement({ ...base, agentId: BigInt(l2.agentId), provider: l2.provider, seq: 1, prev: null, window: { fromBlock: PAD_FROM, toBlock: head2, toTime: toTime2 }, jobs: { accepted: [], leaves: [], outstanding: [] } });
  await post(FORGER, BigInt(l2.agentId), s2, { hash: `0x${"11".repeat(32)}` });
  v = await verifyRecord({ client, logsClient: client, pad: PAD, padFrom: PAD_FROM, agentId: BigInt(l2.agentId), writer: FORGER.address });
  assert.ok(v.problems.some((p) => /feedbackHash/.test(p)), JSON.stringify(v.problems));
  // The honest writer's records are untouched by the forger's entries.
  for (const x of listings.filter((y) => y.agentId === "19775")) assert.ok((await verifyRecord({ client, logsClient: client, pad: PAD, padFrom: PAD_FROM, agentId: BigInt(x.agentId), writer: WRITER.address })).ok);
});

test("two passes at once land one statement per agent, never two with the same seq", { timeout: 1_200_000 }, async () => {
  const second = privateKeyToAccount("0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a");
  await client.request({ method: "anvil_setBalance" as never, params: [second.address, "0xde0b6b3a7640000"] as never });
  const [a, b] = await Promise.all([writePass(parts(second)), writePass(parts(second))]);
  const posted = [...a.outcomes, ...b.outcomes].filter((o) => o.agentId === "19775" && o.status === "posted");
  assert.equal(posted.length, 1, JSON.stringify([a.outcomes, b.outcomes]));
  const count = await client.readContract({ address: REPUTATION_REGISTRY, abi: reputationAbi, functionName: "getLastIndex", args: [19775n, second.address] });
  assert.equal(count, 1n);
  const v = await verifyRecord({ client, logsClient: client, pad: PAD, padFrom: PAD_FROM, agentId: 19775n, writer: second.address });
  assert.ok(v.ok, JSON.stringify(v.problems));
});

test("a node that drops a job's acceptance or its close is caught against the pad's state, and nothing is posted", { timeout: 1_200_000 }, async () => {
  const writer = privateKeyToAccount("0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6");
  await client.request({ method: "anvil_setBalance" as never, params: [writer.address, "0xde0b6b3a7640000"] as never });
  // The real fork's logs, less the logs of one event: what a node that dropped them would answer.
  const dropping = (topic0: Hex): PublicClient =>
    new Proxy(client, {
      get(target, prop, receiver) {
        if (prop !== "getLogs") return Reflect.get(target, prop, receiver);
        return async (args: Parameters<PublicClient["getLogs"]>[0]) => (await target.getLogs(args as never)).filter((l) => l.topics[0] !== topic0);
      },
    }) as PublicClient;
  // Kai's one job was accepted and completed: without its JobAccepted log, or without its JobCompleted log.
  for (const [event, why] of [["JobAccepted(bytes32,address)", /was accepted at the pad, but no JobAccepted log/], ["JobCompleted(bytes32,address,bytes32)", /is open in the logs, but the pad holds status 6/]] as const) {
    const r = await writePass({ ...parts(writer), logsClient: dropping(keccak256(new TextEncoder().encode(event))) }, { dry: false, only: ["19775"] });
    const o = r.outcomes.find((x) => x.agentId === "19775");
    assert.ok(o !== undefined && o.status === "refused" && why.test(o.reason), JSON.stringify(o));
  }
  const count = await client.readContract({ address: REPUTATION_REGISTRY, abi: reputationAbi, functionName: "getLastIndex", args: [19775n, writer.address] });
  assert.equal(count, 0n, "nothing was posted from the dropped logs");
});
