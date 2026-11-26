// The format: canonical bytes, the data URI, the leaves' tree and its proofs, statements and their shape checks.
import assert from "node:assert/strict";
import { test } from "node:test";
import { keccak256, type Address, type Hex } from "viem";
import {
  MAX_FILE_BYTES,
  OUTCOME,
  ZERO32,
  buildStatement,
  bytesOfUri,
  canonical,
  feedbackHash,
  feedbackUri,
  fileBytes,
  leafHash,
  merkleProof,
  merkleRoot,
  parseStatement,
  verifyProof,
  type Leaf,
  type StatementInput,
} from "../src/profile.ts";

const PAD: Address = "0x1BE28c4F08a548598fE0AA9b16DFD564C82E8055";
const PROVIDER: Address = "0x42b3e9932b89835996301455c043E0Db45903E2d";
const h = (n: number): Hex => keccak256(`0x${n.toString(16).padStart(2, "0")}`);

function leaf(n: number, o: Partial<Leaf> = {}): Leaf {
  return {
    job: h(n),
    provider: PROVIDER,
    client: "0x768e4C46822F00943BcD803E97ccc02A9FDf23CE",
    budget: 1_000_000n * BigInt(n),
    paid: 995_000n * BigInt(n),
    outcome: OUTCOME.completed,
    pool: n % 2 === 0,
    acceptedAt: 1_793_000_000 + n,
    closedAt: 1_793_100_000 + n,
    tx: h(100 + n),
    log: n,
    block: 99_000_000 + n,
    openBlock: 98_990_000 + n,
    openTx: h(200 + n),
    openLog: n,
    ...o,
  };
}

function input(leaves: Leaf[], o: Partial<StatementInput> = {}): StatementInput {
  return {
    chainId: 4663,
    registry: "0x8004A169FB4a3325136EB29fA0ceB6D2e539a432",
    writer: "0x00000000000000000000000000000000000000aA",
    agentId: 9_007_199_254_740_993n,
    pad: PAD,
    padFrom: 98_932_088,
    provider: PROVIDER,
    asset: "0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168",
    decimals: 6,
    seq: 1,
    prev: null,
    window: { fromBlock: 98_932_088, toBlock: 104_000_000, toTime: 1_793_600_000 },
    createdAt: new Date("2026-11-04T00:00:00.123Z"),
    jobs: { accepted: leaves.map((l) => l.budget), leaves, outstanding: [] },
    ...o,
  };
}

test("canonical JSON: keys sorted by UTF-16 code units, no whitespace, integers only", () => {
  assert.equal(canonical({ b: 1, a: [true, null, "x"], A: { z: "", "é": 2 } }), '{"A":{"z":"","é":2},"a":[true,null,"x"],"b":1}');
  assert.throws(() => canonical({ a: 1.5 }));
  assert.throws(() => canonical({ a: -1 }));
  assert.throws(() => canonical({ a: 2 ** 53 }));
  assert.throws(() => canonical({ a: "line\nbreak" }));
  assert.throws(() => canonical({ a: undefined }));
});

test("the data URI round-trips; another spelling of the same bytes is refused", () => {
  // 10 bytes: base64 ends in "==".
  const bytes = new TextEncoder().encode('{"a":"bc"}');
  const uri = feedbackUri(bytes);
  assert.ok(uri.endsWith("=="));
  assert.ok(uri.startsWith("data:application/json;base64,"));
  assert.deepEqual(bytesOfUri(uri), bytes);
  assert.equal(bytesOfUri(uri.replace("data:application/json;base64,", "data:application/json,")), null);
  assert.equal(bytesOfUri(`${uri}=`), null);
  assert.equal(bytesOfUri(uri.replace(/=+$/, "")), null);
});

test("the tree: every proof verifies, a forged leaf does not, no leaves give the zero root", () => {
  assert.equal(merkleRoot([]), ZERO32);
  for (const n of [1, 2, 3, 5, 8, 13]) {
    const hashes = Array.from({ length: n }, (_, i) => leafHash(4663, PAD, 7n, leaf(i + 1)));
    const root = merkleRoot(hashes);
    hashes.forEach((x, i) => assert.ok(verifyProof(merkleProof(hashes, i), root, x), `leaf ${i} of ${n}`));
    assert.ok(!verifyProof(merkleProof(hashes, 0), root, leafHash(4663, PAD, 7n, leaf(99))));
  }
  // One field of the leaf changes its hash: each committed field is committed.
  const base = leafHash(4663, PAD, 7n, leaf(1));
  for (const o of [{ paid: 1n }, { outcome: OUTCOME.rejected, paid: 0n }, { pool: true }, { closedAt: 1 }, { log: 9 }, { client: PROVIDER }] as Partial<Leaf>[]) {
    assert.notEqual(leafHash(4663, PAD, 7n, leaf(1, o)), base);
  }
  assert.notEqual(leafHash(4663, PAD, 8n, leaf(1)), base);
  // Aids outside the hash: the blocks and the open log.
  assert.equal(leafHash(4663, PAD, 7n, leaf(1, { block: 1, openBlock: 2, openTx: h(7), openLog: 9 })), base);
});

test("a statement: totals, the value, anchors, and its bytes read back as the same statement", () => {
  const leaves = [
    leaf(1),
    leaf(2),
    leaf(3, { outcome: OUTCOME.rejected, paid: 0n }),
    leaf(4, { outcome: OUTCOME.expired, paid: 0n }),
    leaf(5),
    leaf(6, { client: PROVIDER }),
    leaf(7),
  ];
  const s = buildStatement(input([...leaves].reverse()));
  assert.equal(s.createdAt, "2026-11-04T00:00:00Z");
  assert.equal(s.agentId, "9007199254740993");
  assert.equal(s.work.leaves, 7);
  assert.equal(s.work.closed.completed.count, 5);
  assert.equal(s.work.closed.rejected.count, 1);
  assert.equal(s.work.closed.expired.count, 1);
  assert.equal(s.value, (995_000n * (1n + 2n + 5n + 6n + 7n)).toString());
  assert.equal(s.work.clients, 2);
  assert.equal(s.work.pool.completed, 2);
  assert.equal(s.work.anchors.length, 5);
  assert.deepEqual(s.work.anchors.map((a) => a.log), [3, 4, 5, 6, 7], "the latest leaves, in close order");
  const bytes = fileBytes(s);
  assert.ok(bytes.length < 4_096, `${bytes.length} bytes`);
  const back = parseStatement(bytes);
  assert.ok("statement" in back, JSON.stringify(back));
  assert.equal(canonical(back.statement), canonical(s));
  assert.equal(feedbackHash(bytes), keccak256(bytes));
});

test("shape: a file with an extra field, other spacing, a wrong count or a broken seq is refused", () => {
  const s = buildStatement(input([leaf(1)]));
  const enc = (o: unknown) => new TextEncoder().encode(canonical(o));
  assert.ok("statement" in parseStatement(enc(s)));
  assert.ok("problem" in parseStatement(new TextEncoder().encode(JSON.stringify(s, null, 1))));
  assert.ok("problem" in parseStatement(enc({ ...s, extra: 1 })));
  assert.ok("problem" in parseStatement(enc({ ...s, work: { ...s.work, leaves: 2 } })));
  assert.ok("problem" in parseStatement(enc({ ...s, value: "1" })));
  assert.ok("problem" in parseStatement(enc({ ...s, work: { ...s.work, seq: 2 } })));
  assert.ok("problem" in parseStatement(enc({ ...s, work: { ...s.work, root: ZERO32 } })));
  assert.ok("problem" in parseStatement(enc({ ...s, work: { ...s.work, source: { ...s.work.source, provider: PROVIDER.toLowerCase() } } })));
});

test("a statement refuses what it must not hold", () => {
  assert.throws(() => buildStatement(input([leaf(1, { provider: "0x00000000000000000000000000000000000000bB" })])), /not the provider's/);
  assert.throws(() => buildStatement(input([leaf(1, { block: 1 })])), /outside the window/);
  assert.throws(() => buildStatement(input([leaf(1, { outcome: OUTCOME.rejected })])), /only a completed job pays/);
  assert.throws(() => buildStatement(input([], { seq: 2, prev: null })), /seq 1/);
  assert.throws(() => buildStatement(input([], { window: { fromBlock: 99_000_000, toBlock: 99_000_001, toTime: 1 } })), /seq 1 starts after/);
  const many = Array.from({ length: 5 }, (_, i) => leaf(i + 1));
  assert.ok(fileBytes(buildStatement(input(many))).length < MAX_FILE_BYTES);
});

test("the hidden list fails closed", async () => {
  const { hiddenFromFiles } = await import("../src/hidden.ts");
  const { mkdtempSync, writeFileSync, rmSync } = await import("node:fs");
  const { join } = await import("node:path");
  const { tmpdir } = await import("node:os");
  const d = mkdtempSync(join(tmpdir(), "hide-"));
  try {
    const f = (name: string, text: string) => (writeFileSync(join(d, name), text), join(d, name));
    const ok = f("ok.tsv", "# Ostra's own\n0x42b3e9932b89835996301455c043E0Db45903E2d\tkai\n\n0x97f0039Fb213e08E9cA8e52d616aEa0c9399fF24\n");
    assert.deepEqual([...hiddenFromFiles([ok])!].sort(), ["0x42b3e9932b89835996301455c043e0db45903e2d", "0x97f0039fb213e08e9ca8e52d616aea0c9399ff24"]);
    assert.equal(hiddenFromFiles([]), null);
    assert.equal(hiddenFromFiles([f("empty", "")]), null);
    assert.equal(hiddenFromFiles([f("comments", "# nothing\n\n")]), null);
    // As the board reads it: a line that does not start with an address is skipped.
    assert.deepEqual([...hiddenFromFiles([ok, f("odd", "address\tlabel\n- 0x00000000000000000000000000000000000000AA\n")])!].length, 2);
    assert.equal(hiddenFromFiles([f("header", "address\tlabel\n")]), null);
    assert.equal(hiddenFromFiles([ok, join(d, "missing")]), null);
  } finally {
    rmSync(d, { recursive: true, force: true });
  }
});

test("a raw CID names the sha256 of its file; a registration file names its provider vault once", async () => {
  const { sha256OfCid, providerOfRegistration } = await import("../src/chain.ts");
  const { readFileSync } = await import("node:fs");
  const { createHash } = await import("node:crypto");
  for (const cid of ["bafkreiearlezs7gqjv22yjgzwwp5imyhd42hr5ntpkcyjkvkcysxt3sod4", "bafkreigzvqoiecojypwuqogs4vilpk3qyrzgizqm72yswguydkkxinzhqa"]) {
    const bytes = readFileSync(new URL(`./fixtures/${cid}`, import.meta.url));
    assert.equal(sha256OfCid(cid), `0x${createHash("sha256").update(bytes).digest("hex")}`);
  }
  assert.equal(sha256OfCid("QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"), null);
  assert.equal(sha256OfCid("bafkreiearlezs7gqjv22yjgzwwp5imyhd42hr5ntpkcyjkvkcysxt3sod"), null);
  const kai = JSON.parse(readFileSync(new URL("./fixtures/bafkreiearlezs7gqjv22yjgzwwp5imyhd42hr5ntpkcyjkvkcysxt3sod4", import.meta.url), "utf8"));
  assert.deepEqual(providerOfRegistration(kai, PAD), { provider: "0x42b3e9932b89835996301455c043E0Db45903E2d" });
  const check = JSON.parse(readFileSync(new URL("./fixtures/bafkreigzvqoiecojypwuqogs4vilpk3qyrzgizqm72yswguydkkxinzhqa", import.meta.url), "utf8"));
  assert.ok("problem" in providerOfRegistration(check, PAD));
  assert.ok("problem" in providerOfRegistration({ ...kai, services: [...kai.services, kai.services[1]] }, PAD), "two entries for the pad");
  assert.ok("problem" in providerOfRegistration(kai, "0x00000000000000000000000000000000000000AA"), "another pad");
});

test("parseStatement refuses a byte-order mark and an oversized file", () => {
  const leaves = [leaf(1)];
  const bytes = fileBytes(buildStatement(input(leaves)));
  const bom = new Uint8Array([0xef, 0xbb, 0xbf, ...bytes]);
  assert.ok("problem" in parseStatement(bom));
  assert.ok("problem" in parseStatement(new Uint8Array(MAX_FILE_BYTES + 1)));
});
