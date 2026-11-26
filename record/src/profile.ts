// The format of Ostrapad's work record (ostrapad-work/v1): a statement per agent and block window, posted by Ostra's
// writer to the ERC-8004 Reputation Registry as an ordinary giveFeedback entry whose file travels in the entry itself.
// It follows ERC-8466 (Agent Credit History), the profile Priors wrote for loans on the same registry, applied to work:
// a leaf is a job the agent's provider vault accepted at OstraPad and that closed (completed, rejected or expired), and
// names the OstraPad log that closed it, so anyone holding an RPC endpoint can rebuild every statement.
//
// Pure: nothing here reads the chain or signs.
//
//   entry      giveFeedback(agentId, value, 6, "ostrapad.work", "statement", "", feedbackURI, feedbackHash): value is
//              the USDG released to the provider for the jobs completed in the window (PaymentReleased: pushed, or kept
//              as owed to it when USDG refused the transfer; base units), feedbackURI is
//              "data:application/json;base64," and the base64 of the file's bytes, feedbackHash their keccak256
//   file       UTF-8 JSON in the canonical form of RFC 8785 (keys sorted by UTF-16 code units, no whitespace); every
//              number an integer from 0 to 2^53 - 1, ids and amounts as decimal strings; at most 8,192 bytes
//   leaf       keccak256(bytes.concat(keccak256(abi.encode(uint256 chainId, address pad, uint256 agentId, bytes32 jobId,
//              address provider, address client, uint256 budget, uint256 paid, uint8 outcome, bool pool,
//              uint64 acceptedAt, uint64 closedAt, bytes32 txHash, uint32 logIndex)))), as OpenZeppelin's MerkleProof
//              expects; outcome 1 completed, 2 rejected, 3 expired
//   tree       leaves in close order (block, then log index); each pair hashed sorted (keccak256(min || max)), an odd
//              last node carried up unchanged; the root of no leaves is bytes32(0)
//   chain      per (writer, agent): seq from 1, prev the previous statement's feedbackHash (null for seq 1), windows
//              back to back from OstraPad's deployment block, each ending at a finalized block before the one its
//              entry is posted in; the provider vault, the pad, the asset and the decimals never change along it

import { concat, encodeAbiParameters, getAddress, keccak256, type Address, type Hex } from "viem";

export const VERSION = "ostrapad-work/v1";
export const TAG1 = "ostrapad.work";
export const TAG2 = "statement";
export const DATA_URI_PREFIX = "data:application/json;base64,";
export const MAX_FILE_BYTES = 8_192;
export const MAX_ANCHORS = 5;
export const ZERO32: Hex = `0x${"00".repeat(32)}`;

export const OUTCOME = { completed: 1, rejected: 2, expired: 3 } as const;
export type Outcome = (typeof OUTCOME)[keyof typeof OUTCOME];

/** One closed job of the agent's provider vault: what the leaf commits to, and where its logs are (aids, not committed). */
export type Leaf = {
  job: Hex;
  provider: Address;
  client: Address;
  /** The job's budget (USDG base units), as OstraPad holds it. */
  budget: bigint;
  /** What PaymentReleased released to the provider (pushed, or owed to it when USDG refused the transfer; 0 unless completed). */
  paid: bigint;
  outcome: Outcome;
  pool: boolean;
  acceptedAt: number;
  closedAt: number;
  /** The close log (JobCompleted, JobRejected or JobExpired). */
  tx: Hex;
  log: number;
  block: number;
  /** The provider's JobAccepted log. */
  openBlock: number;
  openTx: Hex;
  openLog: number;
};

export type Totals = { count: number; amount: string };

export type Statement = {
  agentRegistry: string;
  agentId: string;
  clientAddress: string;
  createdAt: string;
  value: string;
  valueDecimals: number;
  tag1: string;
  tag2: string;
  work: {
    v: string;
    market: { name: string; about: string };
    asset: string;
    decimals: number;
    source: { chainId: number; contract: Address; fromBlock: number; provider: Address };
    seq: number;
    prev: Hex | null;
    window: { fromBlock: number; toBlock: number; toTime: number };
    accepted: Totals;
    closed: { completed: Totals; rejected: Totals; expired: Totals };
    pool: { completed: number; rejected: number };
    clients: number;
    outstanding: Totals;
    leaves: number;
    root: Hex;
    anchors: AnchorJson[];
  };
};

export type AnchorJson = {
  job: Hex;
  client: Address;
  budget: string;
  paid: string;
  outcome: number;
  pool: boolean;
  acceptedAt: number;
  closedAt: number;
  tx: Hex;
  log: number;
  block: number;
  openBlock: number;
  openTx: Hex;
  openLog: number;
};

// ---------------------------------------------------------------------------------------------------------------
// Canonical JSON (RFC 8785, for the values this profile holds: strings, safe integers, booleans, null, arrays, objects)
// ---------------------------------------------------------------------------------------------------------------

export function canonical(v: unknown): string {
  if (v === null) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") {
    if (!Number.isSafeInteger(v) || v < 0) throw new RangeError(`not an integer from 0 to 2^53 - 1: ${v}`);
    return String(v);
  }
  if (typeof v === "string") {
    if (/[\u0000-\u001f]/.test(v)) throw new RangeError("a string holds a control character");
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (typeof v === "object") {
    const o = v as Record<string, unknown>;
    // Array.prototype.sort compares UTF-16 code units, as RFC 8785 orders keys.
    const keys = Object.keys(o).sort();
    for (const k of keys) if (o[k] === undefined) throw new RangeError(`key ${k} is undefined`);
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`).join(",")}}`;
  }
  throw new TypeError(`cannot encode a ${typeof v}`);
}

export function fileBytes(s: Statement): Uint8Array {
  const b = new TextEncoder().encode(canonical(s));
  if (b.length > MAX_FILE_BYTES) throw new RangeError(`the statement is ${b.length} bytes, over ${MAX_FILE_BYTES}`);
  return b;
}

export function feedbackUri(bytes: Uint8Array): string {
  return DATA_URI_PREFIX + Buffer.from(bytes).toString("base64");
}

export function feedbackHash(bytes: Uint8Array): Hex {
  return keccak256(bytes);
}

/** The bytes of a feedbackURI, or null when it is not exactly the prefix and canonical (padded, standard) base64. */
export function bytesOfUri(uri: string): Uint8Array | null {
  if (!uri.startsWith(DATA_URI_PREFIX)) return null;
  const b64 = uri.slice(DATA_URI_PREFIX.length);
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64) || b64.length % 4 !== 0) return null;
  const bytes = new Uint8Array(Buffer.from(b64, "base64"));
  if (Buffer.from(bytes).toString("base64") !== b64) return null;
  return bytes;
}

/** A statement read back from its bytes, or why it is not one: UTF-8, canonical, and of this profile's shape. */
export function parseStatement(bytes: Uint8Array): { statement: Statement } | { problem: string } {
  if (bytes.length > MAX_FILE_BYTES) return { problem: `the file is ${bytes.length} bytes, over ${MAX_FILE_BYTES}` };
  let text: string;
  try {
    // ignoreBOM: a leading byte-order mark stays in the text, so the canonical check below refuses it.
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    return { problem: "the file is not UTF-8" };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { problem: "the file is not JSON" };
  }
  try {
    const again = new TextEncoder().encode(canonical(parsed));
    if (again.length !== bytes.length || again.some((b, i) => b !== bytes[i])) return { problem: "the file is not in canonical form" };
  } catch (e) {
    return { problem: `the file is not in canonical form (${(e as Error).message})` };
  }
  const shape = shapeProblem(parsed);
  return shape === null ? { statement: parsed as Statement } : { problem: shape };
}

// ---------------------------------------------------------------------------------------------------------------
// Leaves and the tree
// ---------------------------------------------------------------------------------------------------------------

export function leafHash(chainId: number, pad: Address, agentId: bigint, l: Leaf): Hex {
  const inner = keccak256(
    encodeAbiParameters(
      [
        { type: "uint256" },
        { type: "address" },
        { type: "uint256" },
        { type: "bytes32" },
        { type: "address" },
        { type: "address" },
        { type: "uint256" },
        { type: "uint256" },
        { type: "uint8" },
        { type: "bool" },
        { type: "uint64" },
        { type: "uint64" },
        { type: "bytes32" },
        { type: "uint32" },
      ],
      [BigInt(chainId), getAddress(pad), agentId, l.job, getAddress(l.provider), getAddress(l.client), l.budget, l.paid, l.outcome, l.pool, BigInt(l.acceptedAt), BigInt(l.closedAt), l.tx, l.log],
    ),
  );
  return keccak256(concat([inner]));
}

function pair(a: Hex, b: Hex): Hex {
  return BigInt(a) < BigInt(b) ? keccak256(concat([a, b])) : keccak256(concat([b, a]));
}

/** The levels of the tree, leaves first. */
function levels(hashes: Hex[]): Hex[][] {
  const out: Hex[][] = [hashes];
  let level = hashes;
  while (level.length > 1) {
    const next: Hex[] = [];
    for (let i = 0; i < level.length; i += 2) next.push(i + 1 < level.length ? pair(level[i]!, level[i + 1]!) : level[i]!);
    out.push(next);
    level = next;
  }
  return out;
}

export function merkleRoot(hashes: Hex[]): Hex {
  if (hashes.length === 0) return ZERO32;
  return levels(hashes).at(-1)![0]!;
}

/** The proof of leaf `index`, as OpenZeppelin's MerkleProof.verify takes it. */
export function merkleProof(hashes: Hex[], index: number): Hex[] {
  if (index < 0 || index >= hashes.length) throw new RangeError("no such leaf");
  const proof: Hex[] = [];
  let i = index;
  for (const level of levels(hashes).slice(0, -1)) {
    const sibling = i % 2 === 0 ? i + 1 : i - 1;
    if (sibling < level.length) proof.push(level[sibling]!);
    i = Math.floor(i / 2);
  }
  return proof;
}

export function verifyProof(proof: Hex[], root: Hex, leaf: Hex): boolean {
  return proof.reduce((h, p) => pair(h, p), leaf) === root;
}

export function sortLeaves(leaves: Leaf[]): Leaf[] {
  return [...leaves].sort((a, b) => a.block - b.block || a.log - b.log);
}

// ---------------------------------------------------------------------------------------------------------------
// Statements
// ---------------------------------------------------------------------------------------------------------------

export type Jobs = {
  /** The provider's jobs accepted in the window: their budgets. */
  accepted: bigint[];
  /** The provider's jobs closed in the window. */
  leaves: Leaf[];
  /** Jobs accepted at or before the window's end and not closed by then: their budgets. */
  outstanding: bigint[];
};

export type StatementInput = {
  chainId: number;
  registry: Address;
  writer: Address;
  agentId: bigint;
  pad: Address;
  padFrom: number;
  provider: Address;
  asset: Address;
  decimals: number;
  seq: number;
  prev: Hex | null;
  window: { fromBlock: number; toBlock: number; toTime: number };
  createdAt: Date;
  jobs: Jobs;
};

const sum = (xs: bigint[]) => xs.reduce((s, x) => s + x, 0n);
const totals = (xs: bigint[]): Totals => ({ count: xs.length, amount: sum(xs).toString() });

function anchorOf(l: Leaf): AnchorJson {
  return {
    job: l.job,
    client: getAddress(l.client),
    budget: l.budget.toString(),
    paid: l.paid.toString(),
    outcome: l.outcome,
    pool: l.pool,
    acceptedAt: l.acceptedAt,
    closedAt: l.closedAt,
    tx: l.tx,
    log: l.log,
    block: l.block,
    openBlock: l.openBlock,
    openTx: l.openTx,
    openLog: l.openLog,
  };
}

export function buildStatement(i: StatementInput): Statement {
  if (i.seq < 1 || (i.seq === 1) !== (i.prev === null)) throw new RangeError("seq 1 has no prev; every later one has");
  if (i.window.fromBlock > i.window.toBlock) throw new RangeError("the window is empty");
  if (i.seq === 1 && i.window.fromBlock > i.padFrom) throw new RangeError("seq 1 starts after the pad's first block");
  const leaves = sortLeaves(i.jobs.leaves);
  for (const l of leaves) {
    if (getAddress(l.provider) !== getAddress(i.provider)) throw new RangeError(`job ${l.job} is not the provider's`);
    if (l.block < i.window.fromBlock || l.block > i.window.toBlock) throw new RangeError(`job ${l.job} closed outside the window`);
    if (l.outcome !== OUTCOME.completed && l.paid !== 0n) throw new RangeError(`job ${l.job}: only a completed job pays`);
  }
  const by = (o: Outcome) => leaves.filter((l) => l.outcome === o);
  const completed = by(OUTCOME.completed);
  const hashes = leaves.map((l) => leafHash(i.chainId, i.pad, i.agentId, l));
  const value = sum(completed.map((l) => l.paid));
  return {
    agentRegistry: `eip155:${i.chainId}:${getAddress(i.registry)}`,
    agentId: i.agentId.toString(),
    clientAddress: `eip155:${i.chainId}:${getAddress(i.writer)}`,
    createdAt: i.createdAt.toISOString().replace(/\.\d{3}Z$/, "Z"),
    value: value.toString(),
    valueDecimals: i.decimals,
    tag1: TAG1,
    tag2: TAG2,
    work: {
      v: VERSION,
      market: { name: "Ostrapad", about: "https://github.com/ostraagent/ostrapad" },
      asset: `eip155:${i.chainId}/erc20:${getAddress(i.asset)}`,
      decimals: i.decimals,
      source: { chainId: i.chainId, contract: getAddress(i.pad), fromBlock: i.padFrom, provider: getAddress(i.provider) },
      seq: i.seq,
      prev: i.prev,
      window: i.window,
      accepted: totals(i.jobs.accepted),
      closed: {
        completed: totals(completed.map((l) => l.paid)),
        rejected: totals(by(OUTCOME.rejected).map((l) => l.budget)),
        expired: totals(by(OUTCOME.expired).map((l) => l.budget)),
      },
      pool: { completed: completed.filter((l) => l.pool).length, rejected: by(OUTCOME.rejected).filter((l) => l.pool).length },
      clients: new Set(completed.map((l) => getAddress(l.client))).size,
      outstanding: totals(i.jobs.outstanding),
      leaves: leaves.length,
      root: merkleRoot(hashes),
      anchors: leaves.slice(-MAX_ANCHORS).map(anchorOf),
    },
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Shape
// ---------------------------------------------------------------------------------------------------------------

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const keysAre = (o: Record<string, unknown>, want: string[]) => {
  const k = Object.keys(o).sort();
  const w = [...want].sort();
  return k.length === w.length && k.every((x, n) => x === w[n]);
};
const decStr = (v: unknown) => typeof v === "string" && /^(0|[1-9][0-9]{0,77})$/.test(v);
const int = (v: unknown) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const hex32 = (v: unknown) => typeof v === "string" && /^0x[0-9a-f]{64}$/.test(v);
const addr = (v: unknown) => typeof v === "string" && /^0x[0-9a-fA-F]{40}$/.test(v) && getAddress(v) === v;
const tot = (v: unknown) => isObj(v) && keysAre(v, ["count", "amount"]) && int(v.count) && decStr(v.amount);

/** Why `v` is not a statement of this profile, or null. */
export function shapeProblem(v: unknown): string | null {
  if (!isObj(v)) return "not an object";
  if (!keysAre(v, ["agentRegistry", "agentId", "clientAddress", "createdAt", "value", "valueDecimals", "tag1", "tag2", "work"])) return "the head's fields are not this profile's";
  if (typeof v.agentRegistry !== "string" || !/^eip155:[0-9]+:0x[0-9a-fA-F]{40}$/.test(v.agentRegistry)) return "agentRegistry";
  if (!decStr(v.agentId)) return "agentId";
  if (typeof v.clientAddress !== "string" || !/^eip155:[0-9]+:0x[0-9a-fA-F]{40}$/.test(v.clientAddress)) return "clientAddress";
  if (typeof v.createdAt !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(v.createdAt)) return "createdAt";
  if (!decStr(v.value) || !int(v.valueDecimals) || v.tag1 !== TAG1 || v.tag2 !== TAG2) return "value, valueDecimals or tags";
  const w = v.work;
  if (!isObj(w)) return "work";
  if (!keysAre(w, ["v", "market", "asset", "decimals", "source", "seq", "prev", "window", "accepted", "closed", "pool", "clients", "outstanding", "leaves", "root", "anchors"])) return "work's fields are not this profile's";
  if (w.v !== VERSION) return "work.v";
  if (!isObj(w.market) || !keysAre(w.market, ["name", "about"]) || typeof w.market.name !== "string" || typeof w.market.about !== "string") return "work.market";
  if (typeof w.asset !== "string" || !/^eip155:[0-9]+\/erc20:0x[0-9a-fA-F]{40}$/.test(w.asset) || !int(w.decimals) || w.decimals !== v.valueDecimals) return "work.asset or decimals";
  const s = w.source;
  if (!isObj(s) || !keysAre(s, ["chainId", "contract", "fromBlock", "provider"]) || !int(s.chainId) || !addr(s.contract) || !int(s.fromBlock) || !addr(s.provider)) return "work.source";
  if (!int(w.seq) || (w.seq as number) < 1 || ((w.seq === 1) ? w.prev !== null : !hex32(w.prev))) return "work.seq or prev";
  const win = w.window;
  if (!isObj(win) || !keysAre(win, ["fromBlock", "toBlock", "toTime"]) || !int(win.fromBlock) || !int(win.toBlock) || !int(win.toTime) || (win.fromBlock as number) > (win.toBlock as number)) return "work.window";
  if (!tot(w.accepted) || !tot(w.outstanding)) return "work.accepted or outstanding";
  const c = w.closed;
  if (!isObj(c) || !keysAre(c, ["completed", "rejected", "expired"]) || !tot(c.completed) || !tot(c.rejected) || !tot(c.expired)) return "work.closed";
  if (!isObj(w.pool) || !keysAre(w.pool, ["completed", "rejected"]) || !int(w.pool.completed) || !int(w.pool.rejected)) return "work.pool";
  if (!int(w.clients) || !int(w.leaves) || !hex32(w.root)) return "work.clients, leaves or root";
  const n = (c.completed as Totals).count + (c.rejected as Totals).count + (c.expired as Totals).count;
  if (n !== w.leaves) return "the outcome counts do not add up to leaves";
  if ((w.leaves === 0) !== (w.root === ZERO32)) return "the root is zero exactly when there are no leaves";
  if ((c.completed as Totals).amount !== v.value) return "value is not the completed jobs' pay";
  if (!Array.isArray(w.anchors) || w.anchors.length > MAX_ANCHORS || w.anchors.length > (w.leaves as number) || ((w.leaves as number) > 0 && w.anchors.length === 0)) return "work.anchors";
  for (const a of w.anchors) {
    if (!isObj(a) || !keysAre(a, ["job", "client", "budget", "paid", "outcome", "pool", "acceptedAt", "closedAt", "tx", "log", "block", "openBlock", "openTx", "openLog"])) return "an anchor's fields";
    if (!hex32(a.job) || !addr(a.client) || !decStr(a.budget) || !decStr(a.paid) || ![1, 2, 3].includes(a.outcome as number) || typeof a.pool !== "boolean") return "an anchor";
    if (!int(a.acceptedAt) || !int(a.closedAt) || !hex32(a.tx) || !int(a.log) || !int(a.block) || !int(a.openBlock) || !hex32(a.openTx) || !int(a.openLog)) return "an anchor";
  }
  return null;
}

/** A leaf from an anchor of statement `s` (its provider is the statement's). */
export function leafOfAnchor(s: Statement, a: AnchorJson): Leaf {
  return {
    job: a.job,
    provider: s.work.source.provider,
    client: a.client,
    budget: BigInt(a.budget),
    paid: BigInt(a.paid),
    outcome: a.outcome as Outcome,
    pool: a.pool,
    acceptedAt: a.acceptedAt,
    closedAt: a.closedAt,
    tx: a.tx,
    log: a.log,
    block: a.block,
    openBlock: a.openBlock,
    openTx: a.openTx,
    openLog: a.openLog,
  };
}
