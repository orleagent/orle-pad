// The reader: an agent's work record from one writer, checked against the chain. Every statement's file is checked
// (its URI, its hash, its canonical bytes, its shape and that it matches its entry), the chain of statements is walked
// (seq, prev, back-to-back windows from the pad's first block, a constant source, each window ending at a block before
// the one its entry was posted in, its time that block's), and every statement is rebuilt from the pad's logs: the
// same file, byte for byte, but for when it was written. Jobs closed after the last window are reported as in no
// statement.

import { getAddress, type Address, type Hex, type PublicClient } from "viem";
import { BlockTimes, CHAIN_ID, USDG, USDG_DECIMALS, approvesListing, isRevoked, ownerOf, providerJobs, writerEntries } from "./chain.ts";
import { TAG1, TAG2, buildStatement, bytesOfUri, canonical, feedbackHash, parseStatement, type Statement } from "./profile.ts";

export type Verdict = {
  agentId: string;
  writer: Address;
  ok: boolean;
  problems: string[];
  statements: { seq: number; block: string; window: Statement["work"]["window"]; value: string; leaves: number; rebuilt: boolean }[];
  /** Where the chain of statements ends, or null with none. */
  end: { toBlock: number; toTime: number } | null;
  /** Jobs closed after the end, which no statement covers (null without a statement). */
  closedAfterEnd: number | null;
  /**
   * Whether the provider vault approves the agent's listing now (EIP-1271). The record's checks above say the
   * statements match the pad's logs for the provider vault they name; that the vault is the agent's is this and the
   * registration file (the writer checks both before posting).
   */
  listingApproved: boolean | null;
  readAt: string;
};

export async function verifyRecord(a: { client: PublicClient; logsClient: PublicClient; pad: Address; padFrom: number; agentId: bigint; writer: Address }): Promise<Verdict> {
  // The lower of the two RPCs' heads: entries are read from one and counted at that block on the other.
  const [logsHead, clientHead] = await Promise.all([a.logsClient.getBlockNumber({ cacheTime: 0 }), a.client.getBlockNumber({ cacheTime: 0 })]);
  const head = logsHead < clientHead ? logsHead : clientHead;
  const problems: string[] = [];
  const v: Verdict = { agentId: a.agentId.toString(), writer: getAddress(a.writer), ok: false, problems, statements: [], end: null, closedAfterEnd: null, listingApproved: null, readAt: head.toString() };
  const { entries, lastIndex } = await writerEntries(a.client, a.logsClient, a.agentId, a.writer, BigInt(a.padFrom), head);
  if (BigInt(entries.length) !== lastIndex || entries.some((e, i) => e.feedbackIndex !== BigInt(i + 1))) {
    problems.push(`the registry counts ${lastIndex} entries of the writer for this agent; the logs hold ${entries.length} (indexes ${entries.map((e) => e.feedbackIndex).join(",")})`);
  }
  const times = new BlockTimes(a.client);
  let prev: { hash: Hex; s: Statement } | null = null;
  for (const e of entries) {
    const where = `entry ${e.feedbackIndex} (block ${e.block})`;
    if (await isRevoked(a.client, a.agentId, a.writer, e.feedbackIndex)) problems.push(`${where}: revoked (a writer of this profile never revokes)`);
    if (e.tag1 !== TAG1 || e.tag2 !== TAG2) {
      problems.push(`${where}: tags ${e.tag1}/${e.tag2}, not this profile's`);
      continue;
    }
    const bytes = bytesOfUri(e.feedbackURI);
    if (bytes === null) {
      problems.push(`${where}: its feedbackURI is not a canonical data:application/json;base64 URI`);
      continue;
    }
    if (feedbackHash(bytes) !== e.feedbackHash) {
      problems.push(`${where}: feedbackHash is not the keccak256 of the file it carries`);
      continue;
    }
    const parsed = parseStatement(bytes);
    if ("problem" in parsed) {
      problems.push(`${where}: ${parsed.problem}`);
      continue;
    }
    const s = parsed.statement;
    const w = s.work;
    if (s.agentId !== a.agentId.toString() || s.clientAddress !== `eip155:${CHAIN_ID}:${getAddress(a.writer)}` || s.agentRegistry !== `eip155:${CHAIN_ID}:0x8004A169FB4a3325136EB29fA0ceB6D2e539a432`) problems.push(`${where}: the file names another agent, writer or registry`);
    if (e.value.toString() !== s.value || e.valueDecimals !== s.valueDecimals || e.endpoint !== "") problems.push(`${where}: the entry's value, decimals or endpoint differ from its file's`);
    if (w.asset !== `eip155:${CHAIN_ID}/erc20:${USDG}` || w.decimals !== USDG_DECIMALS) problems.push(`${where}: the asset is not USDG`);
    if (w.source.chainId !== CHAIN_ID || w.source.contract !== getAddress(a.pad) || w.source.fromBlock !== a.padFrom) problems.push(`${where}: the source is not the pad from its first block`);
    if (prev === null) {
      if (w.seq !== 1 || w.prev !== null) problems.push(`${where}: the first statement is not seq 1`);
      if (w.window.fromBlock > a.padFrom) problems.push(`${where}: seq 1 starts after the pad's first block`);
    } else {
      if (w.seq !== prev.s.work.seq + 1 || w.prev !== prev.hash) problems.push(`${where}: seq ${w.seq} does not follow seq ${prev.s.work.seq} (or prev is not its hash)`);
      if (w.window.fromBlock !== prev.s.work.window.toBlock + 1) problems.push(`${where}: the window does not start right after the previous one`);
      if (w.source.provider !== prev.s.work.source.provider) problems.push(`${where}: the provider vault changed along the chain`);
    }
    if (BigInt(w.window.toBlock) >= e.block) problems.push(`${where}: the window reaches the block the statement was posted in`);
    else if ((await times.of(BigInt(w.window.toBlock))) !== w.window.toTime) problems.push(`${where}: toTime is not block ${w.window.toBlock}'s time`);
    // The rebuild: the same file from the pad's logs, but for when it was written.
    let rebuilt = false;
    try {
      const jobs = await providerJobs({ client: a.client, logsClient: a.logsClient, pad: a.pad, padFrom: BigInt(a.padFrom), provider: w.source.provider, from: BigInt(w.window.fromBlock), to: BigInt(w.window.toBlock), times });
      const again = buildStatement({
        chainId: CHAIN_ID,
        registry: "0x8004A169FB4a3325136EB29fA0ceB6D2e539a432",
        writer: a.writer,
        agentId: a.agentId,
        pad: a.pad,
        padFrom: a.padFrom,
        provider: w.source.provider,
        asset: USDG,
        decimals: USDG_DECIMALS,
        seq: w.seq,
        prev: w.prev,
        window: w.window,
        createdAt: new Date(Date.parse(s.createdAt)),
        jobs,
      });
      if (canonical(again) !== canonical(s)) {
        const diff = (["value", "work"] as const).filter((k) => canonical(again[k]) !== canonical(s[k]));
        problems.push(`${where}: the rebuild from the pad's logs differs (${diff.join(", ")}): rebuilt leaves ${again.work.leaves}, root ${again.work.root}; the file's ${w.leaves}, ${w.root}`);
      } else rebuilt = true;
    } catch (err) {
      problems.push(`${where}: could not be rebuilt (${(err as Error).message.split("\n")[0]})`);
    }
    v.statements.push({ seq: w.seq, block: e.block.toString(), window: w.window, value: s.value, leaves: w.leaves, rebuilt });
    prev = { hash: e.feedbackHash, s };
  }
  if (prev !== null) {
    const w = prev.s.work;
    v.end = { toBlock: w.window.toBlock, toTime: w.window.toTime };
    try {
      const after = await providerJobs({ client: a.client, logsClient: a.logsClient, pad: a.pad, padFrom: BigInt(a.padFrom), provider: w.source.provider, from: BigInt(w.window.toBlock + 1), to: head, times });
      v.closedAfterEnd = after.leaves.length;
    } catch (err) {
      problems.push(`the jobs after the last window could not be read (${(err as Error).message.split("\n")[0]})`);
    }
    const owner = await ownerOf(a.client, a.agentId);
    v.listingApproved = owner === null ? false : await approvesListing(a.client, a.pad, a.agentId, owner, w.source.provider);
  }
  v.ok = problems.length === 0;
  return v;
}
