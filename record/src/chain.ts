// What the work record reads from Robinhood Chain: a provider vault's jobs at OstraPad (from its logs, plus each job's
// budget, which OstraPad never changes after the job is created), the ERC-8004 registries (an agent's owner, a
// writer's entries for an agent), and whether a provider vault approved an agent's Ostrapad listing (EIP-1271).

import { createHash } from "node:crypto";
import { encodeAbiParameters, getAddress, isAddress, keccak256, parseAbi, parseAbiItem, type Address, type Hex, type Log, type PublicClient } from "viem";
import { OUTCOME, type Leaf } from "./profile.ts";

export const CHAIN_ID = 4663;
export const IDENTITY_REGISTRY: Address = "0x8004A169FB4a3325136EB29fA0ceB6D2e539a432";
export const REPUTATION_REGISTRY: Address = "0x8004BAa17C55a88189AE136b182e5fdA19dE9b63";
export const USDG: Address = "0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168";
export const USDG_DECIMALS = 6;
export const EIP1271_MAGIC: Hex = "0x1626ba7e";

export const padAbi = parseAbi([
  "function job(bytes32 id) view returns ((address client, address provider, address evaluator, uint128 budget, uint128 evaluatorFee, uint8 status, bool pool, bool approved, bool feePaid, uint8 round, uint8 revealed, uint64 expiresAt, uint64 acceptedAt, uint64 revealBy, uint64 submittedAt, uint64 assignedAt, uint64 appealBy, uint64 drawBlock, uint64 drawAt, bytes32 clientCommit, bytes32 providerCommit, bytes32 seed, bytes32 deliverable))",
  "function actionDigest(bytes32 action) view returns (bytes32)",
  "function provider(address a) view returns ((uint128 bond, uint64 lastEnd, uint32 active, uint32 completed, uint32 rejected, uint32 expired, uint32 clients, uint32 fixedCompleted, uint128 volume))",
  "function TOKEN() view returns (address)",
]);
export const reputationAbi = parseAbi([
  "function giveFeedback(uint256 agentId, int128 value, uint8 valueDecimals, string tag1, string tag2, string endpoint, string feedbackURI, bytes32 feedbackHash)",
  "function getLastIndex(uint256 agentId, address clientAddress) view returns (uint64)",
  "function readFeedback(uint256 agentId, address clientAddress, uint64 feedbackIndex) view returns (int128 value, uint8 valueDecimals, string tag1, string tag2, bool isRevoked)",
  "function getSummary(uint256 agentId, address[] clientAddresses, string tag1, string tag2) view returns (uint64 count, int128 summaryValue, uint8 summaryValueDecimals)",
]);
export const identityAbi = parseAbi(["function ownerOf(uint256 tokenId) view returns (address)", "function tokenURI(uint256 tokenId) view returns (string)"]);
const erc1271Abi = parseAbi(["function isValidSignature(bytes32 hash, bytes signature) view returns (bytes4)"]);

export const EV = {
  created: parseAbiItem("event JobCreated(bytes32 indexed jobId, address indexed client, address indexed provider, address evaluator, uint256 expiredAt)"),
  accepted: parseAbiItem("event JobAccepted(bytes32 indexed jobId, address indexed provider)"),
  completed: parseAbiItem("event JobCompleted(bytes32 indexed jobId, address indexed evaluator, bytes32 reason)"),
  rejected: parseAbiItem("event JobRejected(bytes32 indexed jobId, address indexed rejector, bytes32 reason)"),
  expired: parseAbiItem("event JobExpired(bytes32 indexed jobId)"),
  paid: parseAbiItem("event PaymentReleased(bytes32 indexed jobId, address indexed provider, uint256 amount)"),
  feedback: parseAbiItem(
    "event NewFeedback(uint256 indexed agentId, address indexed clientAddress, uint64 feedbackIndex, int128 value, uint8 valueDecimals, string indexed indexedTag1, string tag1, string tag2, string endpoint, string feedbackURI, bytes32 feedbackHash)",
  ),
} as const;

/** The blocks one eth_getLogs asks for at most; a range the node refuses is halved until it answers. */
const LOG_SPAN = 2_000_000n;
const MIN_SPAN = 1_000n;
/** Job ids per topic filter. */
const IDS_PER_QUERY = 100;

/** Every log of `event` matching `args` from `from` to `to`, in chain order. */
export async function logsOf<E extends (typeof EV)[keyof typeof EV]>(client: PublicClient, address: Address, event: E, args: Record<string, unknown> | undefined, from: bigint, to: bigint): Promise<Log[]> {
  const out: Log[] = [];
  let start = from;
  let span = LOG_SPAN;
  while (start <= to) {
    const end = start + span - 1n > to ? to : start + span - 1n;
    try {
      const logs = await client.getLogs({ address, event, ...(args === undefined ? {} : { args }), fromBlock: start, toBlock: end } as never);
      out.push(...(logs as Log[]));
      start = end + 1n;
    } catch (e) {
      if (span <= MIN_SPAN) throw e;
      span /= 2n;
    }
  }
  return out.sort((a, b) => Number(a.blockNumber! - b.blockNumber!) || a.logIndex! - b.logIndex!);
}

async function logsOfJobs(client: PublicClient, pad: Address, event: (typeof EV)["completed" | "rejected" | "expired" | "paid"], ids: Hex[], from: bigint, to: bigint): Promise<Log[]> {
  const out: Log[] = [];
  for (let i = 0; i < ids.length; i += IDS_PER_QUERY) out.push(...(await logsOf(client, pad, event, { jobId: ids.slice(i, i + IDS_PER_QUERY) }, from, to)));
  return out.sort((a, b) => Number(a.blockNumber! - b.blockNumber!) || a.logIndex! - b.logIndex!);
}

const topicWord = (l: Log, i: number): Hex => l.topics[i] as Hex;
const topicAddress = (l: Log, i: number): Address => getAddress(`0x${(l.topics[i] as string).slice(26)}`);

/** Block timestamps, read once each. */
export class BlockTimes {
  readonly #client: PublicClient;
  readonly #seen = new Map<bigint, number>();
  constructor(client: PublicClient) {
    this.#client = client;
  }
  async of(block: bigint): Promise<number> {
    const hit = this.#seen.get(block);
    if (hit !== undefined) return hit;
    const b = await this.#client.getBlock({ blockNumber: block });
    const t = Number(b.timestamp);
    this.#seen.set(block, t);
    return t;
  }
}

/** A provider vault's jobs as a window sees them. */
export type ProviderJobs = {
  /** Jobs accepted in [from, to]: their budgets. */
  accepted: bigint[];
  /** Jobs closed in [from, to] (accepted earlier or in the window). */
  leaves: Leaf[];
  /** Jobs accepted at or before `to` and not closed by then. */
  outstanding: bigint[];
  /** Jobs closed after `to` (up to `head`), for a reader to report past a chain's end. */
  closedAfter: number;
  /** The provider's record as OstraPad keeps it (provider()), worked out from the logs up to `to`. */
  record: PadRecord;
};

/** What OstraPad's provider() holds of a provider's jobs (its bond and last end aside). */
export type PadRecord = { active: number; completed: number; rejected: number; expired: number; clients: number; fixedCompleted: number; volume: bigint };

/** OstraPad's jobs under 1 USDG do not build a provider's record (RECORD_MIN_BUDGET). */
const RECORD_MIN_BUDGET = 1_000_000n;

/** The provider's record as OstraPad held it at `block` (an archive read). */
export async function padRecordAt(client: PublicClient, pad: Address, provider: Address, block: bigint): Promise<PadRecord> {
  const r = await client.readContract({ address: pad, abi: padAbi, functionName: "provider", args: [getAddress(provider)], blockNumber: block });
  return { active: Number(r.active), completed: Number(r.completed), rejected: Number(r.rejected), expired: Number(r.expired), clients: Number(r.clients), fixedCompleted: Number(r.fixedCompleted), volume: BigInt(r.volume) };
}

/**
 * The provider vault's jobs at the pad for the window [from, to], read from the pad's logs from `padFrom` (a job closed
 * in the window may have been accepted before it) up to `head` (only to count jobs closed after the window).
 */
/** OstraPad's Status enum: Accepted, Submitted, Decided and Appealed are a job still open; then the three closes. */
const STATUS = { open: 1, accepted: 2, submitted: 3, decided: 4, appealed: 5, completed: 6, rejected: 7, expired: 8 } as const;

/**
 * `stateAt` (the writer: the window's end, an archive read): the logs are also checked against each job's state at
 * that block, so that a node that dropped a log is caught even where provider() would not show it. Every job created
 * for the provider that OstraPad says was accepted by then must have its JobAccepted log; every closed leaf's job must
 * be in the state its close says; every job counted open must still be open. Without it (the reader, on any RPC), each
 * job's budget is read at the latest block (it never changes).
 */
export async function providerJobs(a: { client: PublicClient; logsClient: PublicClient; pad: Address; padFrom: bigint; provider: Address; from: bigint; to: bigint; head?: bigint; times?: BlockTimes; stateAt?: bigint }): Promise<ProviderJobs> {
  const head = a.head ?? a.to;
  const times = a.times ?? new BlockTimes(a.client);
  const provider = getAddress(a.provider);
  const acceptLogs = await logsOf(a.logsClient, a.pad, EV.accepted, { provider }, a.padFrom, head);
  const acceptedById = new Map<Hex, Log>();
  for (const l of acceptLogs) if (!acceptedById.has(topicWord(l, 1))) acceptedById.set(topicWord(l, 1), l);
  const ids = [...acceptedById.keys()];
  const created = new Map<Hex, { client: Address; evaluator: Address }>();
  for (const l of await logsOf(a.logsClient, a.pad, EV.created, { provider }, a.padFrom, head)) {
    const evaluator = getAddress(`0x${(l.data as string).slice(26, 66)}`);
    created.set(topicWord(l, 1), { client: topicAddress(l, 2), evaluator });
  }
  const closes: { log: Log; outcome: Leaf["outcome"] }[] = [];
  for (const [event, outcome] of [[EV.completed, OUTCOME.completed], [EV.rejected, OUTCOME.rejected], [EV.expired, OUTCOME.expired]] as const) {
    for (const l of await logsOfJobs(a.logsClient, a.pad, event, ids, a.padFrom, head)) {
      // A job's close comes after its acceptance (cancel and an Open job's expiry close jobs nobody accepted).
      const acc = acceptedById.get(topicWord(l, 1));
      if (acc !== undefined && (l.blockNumber! > acc.blockNumber! || (l.blockNumber === acc.blockNumber && l.logIndex! > acc.logIndex!))) closes.push({ log: l, outcome });
    }
  }
  const paid = new Map<Hex, bigint>();
  for (const l of await logsOfJobs(a.logsClient, a.pad, EV.paid, ids, a.padFrom, head)) {
    if (topicAddress(l, 2) !== provider) continue;
    paid.set(topicWord(l, 1), BigInt(l.data as Hex));
  }
  const closeOf = new Map<Hex, { log: Log; outcome: Leaf["outcome"] }>();
  for (const c of closes) {
    const id = topicWord(c.log, 1);
    if (closeOf.has(id)) throw new Error(`job ${id} closed twice at the pad`);
    closeOf.set(id, c);
  }
  const budgets = new Map<Hex, bigint>();
  const statusAt = new Map<Hex, number>();
  const read = a.stateAt === undefined ? ids : [...new Set([...ids, ...created.keys()])];
  for (const id of read) {
    const j = await a.client.readContract({ address: a.pad, abi: padAbi, functionName: "job", args: [id], ...(a.stateAt === undefined ? {} : { blockNumber: a.stateAt }) });
    if (a.stateAt !== undefined && Number(j.status) === 0) continue; // created after the block read
    if (getAddress(j.provider) !== provider) throw new Error(`job ${id} is not ${provider}'s at the pad`);
    budgets.set(id, BigInt(j.budget));
    statusAt.set(id, Number(j.status));
    if (a.stateAt !== undefined && j.acceptedAt !== 0n && !acceptedById.has(id)) throw new Error(`job ${id} was accepted at the pad, but no JobAccepted log of it was read`);
  }

  const out: ProviderJobs = { accepted: [], leaves: [], outstanding: [], closedAfter: 0, record: { active: 0, completed: 0, rejected: 0, expired: 0, clients: 0, fixedCompleted: 0, volume: 0n } };
  const clients = new Set<Address>();
  for (const [id, acc] of acceptedById) {
    const accBlock = acc.blockNumber!;
    const budget = budgets.get(id)!;
    const close = closeOf.get(id);
    // The record OstraPad keeps, as of `to` (its _finishCompleted, _finishRejected, _finishExpired, _endProvider).
    if (accBlock <= a.to) {
      if (close === undefined || close.log.blockNumber! > a.to) out.record.active++;
      else {
        const c = created.get(id);
        const pool = c !== undefined && c.evaluator === "0x0000000000000000000000000000000000000000";
        const counts = pool && budget >= RECORD_MIN_BUDGET;
        if (close.outcome === OUTCOME.completed) {
          if (counts) {
            out.record.completed++;
            out.record.volume += budget;
            clients.add(c!.client);
          } else if (!pool) out.record.fixedCompleted++;
        } else if (close.outcome === OUTCOME.rejected) {
          if (counts) out.record.rejected++;
        } else out.record.expired++;
      }
    }
    if (accBlock >= a.from && accBlock <= a.to) out.accepted.push(budget);
    if (accBlock > a.to) continue;
    if (close === undefined || close.log.blockNumber! > a.to) {
      out.outstanding.push(budget);
      if (close !== undefined) out.closedAfter++;
      continue;
    }
    if (close.log.blockNumber! < a.from) continue;
    const c = created.get(id);
    if (c === undefined) throw new Error(`job ${id} has no JobCreated log at the pad`);
    const isPaid = close.outcome === OUTCOME.completed;
    const pay = paid.get(id);
    if (isPaid && pay === undefined) throw new Error(`completed job ${id} has no PaymentReleased to its provider`);
    out.leaves.push({
      job: id,
      provider,
      client: c.client,
      budget,
      paid: isPaid ? pay! : 0n,
      outcome: close.outcome,
      pool: c.evaluator === "0x0000000000000000000000000000000000000000",
      acceptedAt: await times.of(accBlock),
      closedAt: await times.of(close.log.blockNumber!),
      tx: close.log.transactionHash!,
      log: close.log.logIndex!,
      block: Number(close.log.blockNumber!),
      openBlock: Number(accBlock),
      openTx: acc.transactionHash!,
      openLog: acc.logIndex!,
    });
  }
  out.record.clients = clients.size;
  if (a.stateAt !== undefined) {
    if (a.stateAt !== a.to) throw new Error("stateAt must be the window's end");
    const want = { [OUTCOME.completed]: STATUS.completed, [OUTCOME.rejected]: STATUS.rejected, [OUTCOME.expired]: STATUS.expired } as Record<number, number>;
    for (const [id, acc] of acceptedById) {
      if (acc.blockNumber! > a.to) continue;
      const close = closeOf.get(id);
      const st = statusAt.get(id);
      if (close !== undefined && close.log.blockNumber! <= a.to) {
        if (st !== want[close.outcome]) throw new Error(`job ${id} closed with outcome ${close.outcome} in the logs, but the pad holds status ${st}`);
      } else if (st === undefined || st < STATUS.accepted || st > STATUS.appealed) throw new Error(`job ${id} is open in the logs, but the pad holds status ${st}`);
    }
  }
  return out;
}

/** A writer's entries for an agent, from the registry's NewFeedback logs (with the registry's own count to check them). */
export type Entry = { feedbackIndex: bigint; value: bigint; valueDecimals: number; tag1: string; tag2: string; endpoint: string; feedbackURI: string; feedbackHash: Hex; block: bigint; tx: Hex };

export async function writerEntries(client: PublicClient, logsClient: PublicClient, agentId: bigint, writer: Address, from: bigint, to?: bigint): Promise<{ entries: Entry[]; lastIndex: bigint }> {
  const head = to ?? (await logsClient.getBlockNumber({ cacheTime: 0 }));
  const logs = await logsOf(logsClient, REPUTATION_REGISTRY, EV.feedback, { agentId, clientAddress: getAddress(writer) }, from, head);
  const entries: Entry[] = logs.map((l) => {
    const d = (l as Log & { args: Record<string, unknown> }).args;
    return {
      feedbackIndex: BigInt(d.feedbackIndex as bigint),
      value: BigInt(d.value as bigint),
      valueDecimals: Number(d.valueDecimals),
      tag1: String(d.tag1),
      tag2: String(d.tag2),
      endpoint: String(d.endpoint),
      feedbackURI: String(d.feedbackURI),
      feedbackHash: d.feedbackHash as Hex,
      block: l.blockNumber!,
      tx: l.transactionHash!,
    };
  });
  const lastIndex = await client.readContract({ address: REPUTATION_REGISTRY, abi: reputationAbi, functionName: "getLastIndex", args: [agentId, getAddress(writer)], blockNumber: head });
  return { entries, lastIndex: BigInt(lastIndex) };
}

/** The digest an Ostra provider vault approves for an agent's listing (sdk padListingDigest), from the pad's actionDigest. */
export async function listingDigest(client: PublicClient, pad: Address, agentId: bigint, owner: Address): Promise<Hex> {
  const action = keccak256(encodeAbiParameters([{ type: "string" }, { type: "uint256" }, { type: "address" }], ["listing", agentId, getAddress(owner)]));
  return client.readContract({ address: pad, abi: padAbi, functionName: "actionDigest", args: [action] });
}

/** Whether `provider` approves `agentId`'s listing now (EIP-1271), the agent's identity owned by `owner`. */
export async function approvesListing(client: PublicClient, pad: Address, agentId: bigint, owner: Address, provider: Address): Promise<boolean> {
  const digest = await listingDigest(client, pad, agentId, owner);
  try {
    const r = await client.readContract({ address: getAddress(provider), abi: erc1271Abi, functionName: "isValidSignature", args: [digest, "0x"] });
    return r.toLowerCase() === EIP1271_MAGIC;
  } catch {
    return false;
  }
}

export async function ownerOf(client: PublicClient, agentId: bigint): Promise<Address | null> {
  try {
    return getAddress(await client.readContract({ address: IDENTITY_REGISTRY, abi: identityAbi, functionName: "ownerOf", args: [agentId] }));
  } catch {
    return null;
  }
}

/** Whether the writer's entry `index` for `agentId` was revoked (a writer of this profile never revokes). */
export async function isRevoked(client: PublicClient, agentId: bigint, writer: Address, index: bigint): Promise<boolean> {
  const r = await client.readContract({ address: REPUTATION_REGISTRY, abi: reputationAbi, functionName: "readFeedback", args: [agentId, getAddress(writer), index] });
  return r[4];
}

// ---------------------------------------------------------------------------------------------------------------
// The identity side of a listing: the registration file the owner pointed the agent at names the provider vault
// ---------------------------------------------------------------------------------------------------------------

/** The most a registration file may be. */
export const REGISTRATION_MAX_BYTES = 65_536;
/** CIDv1, raw codec, sha2-256 multihash of 32 bytes: what Ostra's uploader makes of a registration file. */
const RAW_SHA256_PREFIX = [0x01, 0x55, 0x12, 0x20];

/** The sha256 a raw CIDv1 (base32, "b...") names, or null for any other CID. */
export function sha256OfCid(cid: string): Hex | null {
  if (!/^b[a-z2-7]+$/.test(cid)) return null;
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of cid.slice(1)) {
    value = ((value << 5) | alphabet.indexOf(ch)) & 0xfff;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (bits >= 5 || (value & ((1 << bits) - 1)) !== 0) return null;
  if (out.length !== 36 || RAW_SHA256_PREFIX.some((v, i) => out[i] !== v)) return null;
  return `0x${Buffer.from(out.slice(4)).toString("hex")}`;
}

/** The provider vault the registration file names in its Ostrapad entry (sdk padListingFromFile), or why none. */
export function providerOfRegistration(file: unknown, pad: Address): { provider: Address } | { problem: string } {
  const services = typeof file === "object" && file !== null ? (file as { services?: unknown }).services : undefined;
  if (!Array.isArray(services)) return { problem: "the registration file lists no services" };
  const endpoint = `eip155:${CHAIN_ID}:${getAddress(pad)}`.toLowerCase();
  const entries = services.filter((x) => typeof x === "object" && x !== null && (x as { name?: unknown }).name === "Ostrapad" && typeof (x as { endpoint?: unknown }).endpoint === "string" && (x as { endpoint: string }).endpoint.toLowerCase() === endpoint);
  if (entries.length !== 1) return { problem: `the registration file has ${entries.length} Ostrapad entries for this pad` };
  const text = (entries[0] as { provider?: unknown }).provider;
  const prefix = `eip155:${CHAIN_ID}:`;
  const addr = typeof text === "string" && text.startsWith(prefix) ? text.slice(prefix.length) : "";
  if (!isAddress(addr, { strict: false })) return { problem: "the Ostrapad entry names no provider vault" };
  return { provider: getAddress(addr) };
}

/**
 * The provider vault the agent's owner names: the identity's tokenURI (set by the owner), a raw CIDv1 read through
 * `gateways` (each answer checked against the sha256 the CID names, so no gateway can change it), its Ostrapad entry.
 */
export async function registeredProvider(client: PublicClient, agentId: bigint, pad: Address, gateways: readonly string[]): Promise<{ provider: Address } | { problem: string }> {
  let uri: string;
  try {
    uri = await client.readContract({ address: IDENTITY_REGISTRY, abi: identityAbi, functionName: "tokenURI", args: [agentId] });
  } catch {
    return { problem: "the identity has no tokenURI" };
  }
  const cid = uri.startsWith("ipfs://") ? uri.slice("ipfs://".length) : "";
  const digest = sha256OfCid(cid);
  if (digest === null) return { problem: `the registration file is not a raw ipfs:// CID (${uri.slice(0, 80)})` };
  for (const g of gateways) {
    try {
      const res = await fetch(`${g}${cid}`, { signal: AbortSignal.timeout(20_000) });
      if (!res.ok || res.body === null) continue;
      if (Number(res.headers.get("content-length") ?? "0") > REGISTRATION_MAX_BYTES) continue;
      // Read with a cap: an answer larger than any registration file is dropped for the next gateway.
      const chunks: Uint8Array[] = [];
      let size = 0;
      const reader = res.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.length;
        if (size > REGISTRATION_MAX_BYTES) break;
        chunks.push(value);
      }
      if (size > REGISTRATION_MAX_BYTES) {
        await reader.cancel().catch(() => undefined);
        continue;
      }
      const bytes = new Uint8Array(size);
      let at = 0;
      for (const c of chunks) {
        bytes.set(c, at);
        at += c.length;
      }
      if (`0x${createHash("sha256").update(bytes).digest("hex")}` !== digest) continue;
      let file: unknown;
      try {
        file = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
      } catch {
        return { problem: "the registration file is not JSON" };
      }
      return providerOfRegistration(file, pad);
    } catch {
      // the next gateway
    }
  }
  return { problem: "the registration file could not be read" };
}

/** Every entry of `writer` (any agent), from the registry's NewFeedback logs filtered by the writer alone. */
export async function allWriterEntries(logsClient: PublicClient, writer: Address, from: bigint, to: bigint): Promise<(Entry & { agentId: bigint })[]> {
  const logs = await logsOf(logsClient, REPUTATION_REGISTRY, EV.feedback, { clientAddress: getAddress(writer) }, from, to);
  return logs.map((l) => {
    const d = (l as Log & { args: Record<string, unknown> }).args;
    return {
      agentId: BigInt(d.agentId as bigint),
      feedbackIndex: BigInt(d.feedbackIndex as bigint),
      value: BigInt(d.value as bigint),
      valueDecimals: Number(d.valueDecimals),
      tag1: String(d.tag1),
      tag2: String(d.tag2),
      endpoint: String(d.endpoint),
      feedbackURI: String(d.feedbackURI),
      feedbackHash: d.feedbackHash as Hex,
      block: l.blockNumber!,
      tx: l.transactionHash!,
    };
  });
}
