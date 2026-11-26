// The writer: one pass over the agents with an Ostrapad listing, posting each one's next statement to the ERC-8004
// Reputation Registry when its provider vault accepted or closed a job since the last one.
//
// For each agent of the listings (read from Ostra's Ostrapad index, then checked on chain), both sides of the listing
// are read from the chain: the registration file the identity's owner points it at (tokenURI, a raw CID whose bytes
// are checked against it) names the provider vault in its Ostrapad entry, and the provider vault approves the listing
// (EIP-1271 of the pad's listing digest). An agent or vault of the hidden list (Ostra's own) is left out, and so is a
// provider vault named by more than one valid listing or already the source of another agent's statements. Its chain of statements is read back from the registry (the writer's
// NewFeedback logs, complete against getLastIndex, none revoked, each file checked and the chain walked); the next
// window starts right after the last one (at the pad's first block for seq 1) and ends at the chain's finalized
// block. The logs are checked against OstraPad's own state: the provider's record the pad held at the window's end
// (provider(), an archive read) must be the one the logs give, or nothing is posted.
// Before anything is sent the entry is simulated and the registry's count for the agent must still be the one read;
// the transaction carries the nonce read then, so a second pass running at the same time cannot land an entry with
// the same seq; after it lands, its NewFeedback log must carry the expected index and hash. A pass that stops part way
// leaves nothing half done: the chain is read again from the registry on the next pass.

import { decodeEventLog, getAddress, type Account, type Address, type Hex, type PublicClient, type WalletClient } from "viem";
import { BlockTimes, CHAIN_ID, EV, IDENTITY_REGISTRY, REPUTATION_REGISTRY, USDG, USDG_DECIMALS, allWriterEntries, approvesListing, isRevoked, ownerOf, padRecordAt, providerJobs, registeredProvider, reputationAbi, writerEntries } from "./chain.ts";
import { TAG1, TAG2, buildStatement, bytesOfUri, canonical, feedbackHash, feedbackUri, fileBytes, parseStatement, type Statement } from "./profile.ts";

export type Listing = { agentId: string; owner: Address; provider: Address };

export type WriterParts = {
  client: PublicClient;
  logsClient: PublicClient;
  /** IPFS gateways the registration files are read through (URL prefixes ending in /). */
  ipfs: readonly string[];
  wallet: WalletClient;
  account: Account;
  pad: Address;
  padFrom: number;
  listings: () => Promise<Listing[]>;
  /** Accounts (lower case) never written about; null when the list cannot be read (then nothing is written). */
  hidden: () => ReadonlySet<string> | null;
  log: (event: string, fields?: Record<string, unknown>) => void;
  now?: () => Date;
};

export type AgentOutcome =
  | { agentId: string; status: "posted"; seq: number; window: Statement["work"]["window"]; value: string; leaves: number; tx: Hex; bytes: number }
  | { agentId: string; status: "would_post"; seq: number; window: Statement["work"]["window"]; value: string; leaves: number; bytes: number; file: string }
  | { agentId: string; status: "quiet" | "hidden" | "not_listed" | "up_to_date"; note?: string }
  | { agentId: string; status: "refused"; reason: string };

/** The agent's chain of statements from this writer, checked: the last statement (null with none) and its hash. */
async function lastStatement(p: WriterParts, agentId: bigint, head: bigint): Promise<{ s: Statement; hash: Hex; count: bigint } | { s: null; count: bigint } | { refused: string }> {
  const { entries, lastIndex } = await writerEntries(p.client, p.logsClient, agentId, p.account.address, BigInt(p.padFrom), head);
  if (BigInt(entries.length) !== lastIndex || entries.some((e, i) => e.feedbackIndex !== BigInt(i + 1))) {
    return { refused: `the registry counts ${lastIndex} entries of this writer for the agent, the logs read ${entries.length}` };
  }
  let prev: { s: Statement; hash: Hex } | null = null;
  for (const e of entries) {
    const bytes = e.tag1 === TAG1 && e.tag2 === TAG2 ? bytesOfUri(e.feedbackURI) : null;
    const parsed = bytes === null ? null : parseStatement(bytes);
    if (bytes === null || parsed === null || "problem" in parsed || feedbackHash(bytes) !== e.feedbackHash) return { refused: `entry ${e.feedbackIndex} of this writer is not a statement of this profile` };
    if (await isRevoked(p.client, agentId, p.account.address, e.feedbackIndex)) return { refused: `entry ${e.feedbackIndex} of this writer was revoked` };
    const w = parsed.statement.work;
    const follows = prev === null ? w.seq === 1 && w.prev === null : w.seq === prev.s.work.seq + 1 && w.prev === prev.hash && w.window.fromBlock === prev.s.work.window.toBlock + 1;
    if (!follows) return { refused: `entry ${e.feedbackIndex} breaks the chain of statements` };
    prev = { s: parsed.statement, hash: e.feedbackHash };
  }
  return prev === null ? { s: null, count: lastIndex } : { ...prev, count: lastIndex };
}

/** One pass. `dry`: nothing is sent; each statement that would be posted is returned with its file. */
export async function writePass(p: WriterParts, o: { dry: boolean; only?: string[] } = { dry: false }): Promise<{ toBlock: string; outcomes: AgentOutcome[] }> {
  const hidden = p.hidden();
  if (hidden === null) throw new Error("the hidden list cannot be read: nothing is written (Ostra's own agents would not be left out)");
  const final = await p.client.getBlock({ blockTag: "finalized" });
  const toBlock = Number(final.number);
  const toTime = Number(final.timestamp);
  // The lower of the two RPCs' heads: entries are read from one and counted at that block on the other.
  const [logsHead, clientHead] = await Promise.all([p.logsClient.getBlockNumber({ cacheTime: 0 }), p.client.getBlockNumber({ cacheTime: 0 })]);
  const head = logsHead < clientHead ? logsHead : clientHead;
  if (BigInt(toBlock) > head) throw new Error(`the logs RPC is at block ${head}, behind the finalized block ${toBlock}: try again`);
  const times = new BlockTimes(p.client);
  const outcomes: AgentOutcome[] = [];
  const all = await p.listings();
  p.log("pass", { listings: all.length, hidden: hidden.size, toBlock, dry: o.dry });
  // 1. Each listing's two sides on chain: the identity's owner and its registration file, and the provider vault's
  //    approval. Only the listings that pass count below.
  const valid: (Listing & { id: bigint })[] = [];
  for (const l of all) {
    try {
      const agentId = BigInt(l.agentId);
      const owner = await ownerOf(p.client, agentId);
      if (owner === null || owner !== getAddress(l.owner)) {
        outcomes.push({ agentId: l.agentId, status: "not_listed", note: "its identity's owner is not the listing's" });
        continue;
      }
      if (hidden.has(owner.toLowerCase()) || hidden.has(l.provider.toLowerCase())) {
        outcomes.push({ agentId: l.agentId, status: "hidden" });
        continue;
      }
      if (getAddress(p.account.address) === owner) {
        outcomes.push({ agentId: l.agentId, status: "refused", reason: "the writer owns this agent" });
        continue;
      }
      const registered = await registeredProvider(p.client, agentId, p.pad, p.ipfs);
      if ("problem" in registered) {
        outcomes.push({ agentId: l.agentId, status: "not_listed", note: registered.problem });
        continue;
      }
      if (registered.provider !== getAddress(l.provider)) {
        outcomes.push({ agentId: l.agentId, status: "not_listed", note: `its registration file names provider vault ${registered.provider}, not ${getAddress(l.provider)}` });
        continue;
      }
      if (!(await approvesListing(p.client, p.pad, agentId, owner, l.provider))) {
        outcomes.push({ agentId: l.agentId, status: "not_listed", note: "its provider vault does not approve the listing" });
        continue;
      }
      valid.push({ ...l, provider: getAddress(l.provider), id: agentId });
    } catch (err) {
      outcomes.push({ agentId: l.agentId, status: "refused", reason: (err as Error).message.split("\n")[0] ?? "error" });
    }
  }
  // 2. A provider vault speaks for one agent: named by more than one valid listing, or already the source of another
  //    agent's chain of statements from this writer, it is refused (its jobs would count for two agents).
  const named = new Map<string, number>();
  for (const l of valid) named.set(l.provider, (named.get(l.provider) ?? 0) + 1);
  const usedBy = new Map<string, Set<string>>();
  for (const e of await allWriterEntries(p.logsClient, p.account.address, BigInt(p.padFrom), head)) {
    const bytes = e.tag1 === TAG1 && e.tag2 === TAG2 ? bytesOfUri(e.feedbackURI) : null;
    const parsed = bytes === null ? null : parseStatement(bytes);
    if (parsed === null || "problem" in parsed) continue;
    const v = parsed.statement.work.source.provider;
    if (!usedBy.has(v)) usedBy.set(v, new Set());
    usedBy.get(v)!.add(e.agentId.toString());
  }
  for (const l of valid.filter((x) => o.only === undefined || o.only.includes(x.agentId))) {
    const agentId = l.id;
    try {
      if ((named.get(l.provider) ?? 0) > 1) {
        outcomes.push({ agentId: l.agentId, status: "refused", reason: "its provider vault is named by more than one listing" });
        continue;
      }
      const others = [...(usedBy.get(l.provider) ?? [])].filter((a) => a !== l.agentId);
      if (others.length > 0) {
        outcomes.push({ agentId: l.agentId, status: "refused", reason: `its provider vault is the source of agent ${others.join(", ")}'s statements` });
        continue;
      }
      const last = await lastStatement(p, agentId, head);
      if ("refused" in last) {
        outcomes.push({ agentId: l.agentId, status: "refused", reason: last.refused });
        continue;
      }
      const provider = l.provider;
      if (last.s !== null && last.s.work.source.provider !== provider) {
        outcomes.push({ agentId: l.agentId, status: "refused", reason: `the listing names provider vault ${provider}, the chain of statements ${last.s.work.source.provider}` });
        continue;
      }
      const fromBlock = last.s === null ? p.padFrom : last.s.work.window.toBlock + 1;
      if (fromBlock > toBlock) {
        outcomes.push({ agentId: l.agentId, status: "up_to_date" });
        continue;
      }
      const jobs = await providerJobs({ client: p.client, logsClient: p.logsClient, pad: p.pad, padFrom: BigInt(p.padFrom), provider, from: BigInt(fromBlock), to: BigInt(toBlock), times, stateAt: BigInt(toBlock) });
      if (jobs.accepted.length === 0 && jobs.leaves.length === 0) {
        outcomes.push({ agentId: l.agentId, status: "quiet" });
        continue;
      }
      const seq = last.s === null ? 1 : last.s.work.seq + 1;
      const createdAt = (p.now ?? (() => new Date()))();
      const build = (j: typeof jobs) =>
        buildStatement({
          chainId: CHAIN_ID,
          registry: IDENTITY_REGISTRY,
          writer: p.account.address,
          agentId,
          pad: p.pad,
          padFrom: p.padFrom,
          provider,
          asset: USDG,
          decimals: USDG_DECIMALS,
          seq,
          prev: last.s === null ? null : (last as { hash: Hex }).hash,
          window: { fromBlock, toBlock, toTime },
          createdAt,
          jobs: j,
        });
      const s = build(jobs);
      // The logs against OstraPad's own state: the provider's record it held at the window's end must be the one the
      // logs give, or nothing is posted (a permanent entry must not rest on a node that dropped a log).
      const held = await padRecordAt(p.client, p.pad, provider, BigInt(toBlock));
      if (canonical({ ...held, volume: held.volume.toString() }) !== canonical({ ...jobs.record, volume: jobs.record.volume.toString() })) {
        outcomes.push({ agentId: l.agentId, status: "refused", reason: `the logs give the record ${JSON.stringify({ ...jobs.record, volume: jobs.record.volume.toString() })}, OstraPad held ${JSON.stringify({ ...held, volume: held.volume.toString() })} at block ${toBlock}` });
        continue;
      }
      const bytes = fileBytes(s);
      const uri = feedbackUri(bytes);
      const hash = feedbackHash(bytes);
      const value = BigInt(s.value);
      if (o.dry) {
        outcomes.push({ agentId: l.agentId, status: "would_post", seq, window: s.work.window, value: s.value, leaves: s.work.leaves, bytes: bytes.length, file: new TextDecoder().decode(bytes) });
        continue;
      }
      const args = [agentId, value, USDG_DECIMALS, TAG1, TAG2, "", uri, hash] as const;
      await p.client.simulateContract({ address: REPUTATION_REGISTRY, abi: reputationAbi, functionName: "giveFeedback", args, account: p.account });
      // The nonce is read before the count: a transaction of another pass that lands after it makes this one fail
      // ("nonce too low") instead of landing a second entry with the same seq.
      // Both at one block, so that a node behind another cannot pair a new nonce with an old count.
      const at = await p.client.getBlockNumber({ cacheTime: 0 });
      const nonce = await p.client.getTransactionCount({ address: p.account.address, blockNumber: at });
      const count = await p.client.readContract({ address: REPUTATION_REGISTRY, abi: reputationAbi, functionName: "getLastIndex", args: [agentId, p.account.address], blockNumber: at });
      if (BigInt(count) !== last.count) throw new Error(`the registry's count of this writer's entries for agent ${agentId} moved (${last.count} to ${count}): nothing sent`);
      const tx = await p.wallet.writeContract({ address: REPUTATION_REGISTRY, abi: reputationAbi, functionName: "giveFeedback", args, account: p.account, chain: null, nonce });
      const r = await p.client.waitForTransactionReceipt({ hash: tx, timeout: 180_000 });
      if (r.status !== "success") throw new Error(`the entry ${tx} reverted`);
      const landed = r.logs
        .filter((x) => getAddress(x.address) === REPUTATION_REGISTRY)
        .flatMap((x) => {
          try {
            return [decodeEventLog({ abi: [EV.feedback], data: x.data, topics: x.topics })];
          } catch {
            return [];
          }
        });
      const mine = landed.filter((x) => x.args.agentId === agentId && getAddress(x.args.clientAddress) === getAddress(p.account.address));
      if (mine.length !== 1 || mine[0]!.args.feedbackIndex !== last.count + 1n || mine[0]!.args.feedbackHash !== hash) {
        throw new Error(`the entry ${tx} landed without the NewFeedback log expected (index ${last.count + 1n}, hash ${hash})`);
      }
      p.log("posted", { agentId: l.agentId, seq, fromBlock, toBlock, value: s.value, leaves: s.work.leaves, bytes: bytes.length, tx, gasUsed: r.gasUsed.toString() });
      outcomes.push({ agentId: l.agentId, status: "posted", seq, window: s.work.window, value: s.value, leaves: s.work.leaves, tx, bytes: bytes.length });
    } catch (err) {
      const reason = (err as Error).message.split("\n")[0] ?? "error";
      p.log("agent_failed", { agentId: l.agentId, reason });
      outcomes.push({ agentId: l.agentId, status: "refused", reason });
    }
  }
  return { toBlock: String(toBlock), outcomes: outcomes.filter((x) => o.only === undefined || o.only.includes(x.agentId)) };
}

/** The listings of Ostra's Ostrapad index (GET <url>?offset=&limit=100, every page): agent, owner and provider vault. */
export function indexListings(url: string): () => Promise<Listing[]> {
  return async () => {
    const out: Listing[] = [];
    const seen = new Set<string>();
    for (let offset = 0; offset < 100_000; offset += 100) {
      const res = await fetch(`${url}?offset=${offset}&limit=100`, { signal: AbortSignal.timeout(30_000) });
      if (!res.ok) throw new Error(`the Ostrapad index answered ${res.status}`);
      const j = (await res.json()) as { total: number; agents: { agentId: string; owner: string; provider: string | null }[] };
      for (const a of j.agents) {
        if (!/^[0-9]{1,30}$/.test(a.agentId) || a.provider === null || !/^0x[0-9a-fA-F]{40}$/.test(a.provider) || !/^0x[0-9a-fA-F]{40}$/.test(a.owner)) continue;
        if (seen.has(a.agentId)) continue;
        seen.add(a.agentId);
        out.push({ agentId: a.agentId, owner: getAddress(a.owner), provider: getAddress(a.provider) });
      }
      if (!Array.isArray(j.agents) || j.agents.length === 0 || typeof j.total !== "number" || offset + 100 >= j.total) break;
    }
    return out;
  };
}
