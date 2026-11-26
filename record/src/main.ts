// Ostrapad's work record: the command.
//
//   node src/main.ts key              creates the writer's key file if it is missing (mode 0600; never printed) and
//                                     prints the writer's address
//   node src/main.ts write [--dry] [--agent <id>]...
//                                     one pass of the writer (writer.ts); --dry sends nothing and prints the files
//   node src/main.ts verify <agentId> [--writer 0x...]
//                                     the reader (reader.ts): exit 0 when every check passed, 1 on a problem, 2 when
//                                     the writer has no statement for the agent
//
// Environment:
//   OSTRA_RECORD_RPC_URL_FILE   a file (0600) holding the Robinhood Chain RPC URL for reads and sends, an archive node
//                               (the writer reads OstraPad's state at the window's end) (default
//                               /etc/ostra/robinhood-rpc.url); OSTRA_RECORD_RPC_URL instead, for a fork. Never printed
//   OSTRA_RECORD_LOGS_RPC       the RPC for eth_getLogs (default Robinhood Chain's public RPC, which serves wide ranges)
//   OSTRA_RECORD_KEY_FILE       the writer's key (default /etc/ostra/orle-pad-record.key)
//   OSTRA_RECORD_LISTINGS_URL   Ostra's Ostrapad index (default http://127.0.0.1:4900/api/v1/pad/listings)
//   OSTRA_RECORD_HIDE           files of the accounts never written about, comma-separated, one address at the start of
//                               a line (the Ostrapad board's hidden list); write refuses to run without them (hidden.ts)
//   OSTRA_RECORD_IPFS           IPFS gateways the registration files are read through, comma-separated URL prefixes
//                               ending in / (default Ostra's uploader on this machine, http://127.0.0.1:4800/v1/ipfs/)
//   OSTRA_RECORD_LOCK           the lock file of write (default /run/orle-pad-record/write.lock): one pass at a time
//   OSTRA_RECORD_WRITER         the writer verify reads (default the address in deployments/record.json)

import { mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { createPublicClient, createWalletClient, getAddress, http, isAddress, type Address, type PublicClient } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { CHAIN_ID } from "./chain.ts";
import { hiddenFromFiles } from "./hidden.ts";
import { verifyRecord } from "./reader.ts";
import { indexListings, writePass } from "./writer.ts";

const secrets: string[] = [];
const scrub = (t: string) => secrets.reduce((x, s) => (s === "" ? x : x.split(s).join("<rpc>")), t);
/** An RPC URL as given and as viem prints it (normalized), and its path and query, which may carry a key. */
function secret(url: string): void {
  secrets.push(url);
  try {
    const u = new URL(url);
    secrets.push(u.toString());
    if (u.pathname.length > 1) secrets.push(u.pathname);
    if (u.search !== "") secrets.push(u.search);
  } catch {
    // not a URL: the string itself is scrubbed
  }
  secrets.sort((a, b) => b.length - a.length);
}
const say = (line: string) => console.log(scrub(line));
const log = (event: string, fields: Record<string, unknown> = {}) => say(JSON.stringify({ at: new Date().toISOString(), event, ...fields }));

function privateFile(path: string, what: string): string {
  const s = statSync(path);
  if ((s.mode & 0o077) !== 0) throw new Error(`${what} ${path} must be readable by its owner alone (mode ${(s.mode & 0o777).toString(8)})`);
  return readFileSync(path, "utf8").split("\n")[0]!.trim();
}

function deployment(): { pad: Address; fromBlock: number } {
  const path = process.env.ORLE_RECORD_DEPLOYMENT;
  if (!path) throw new Error("Set ORLE_RECORD_DEPLOYMENT to your Orle Pad deployment record.");
  const d = JSON.parse(readFileSync(path, "utf8")) as { chainId: number; ostraPad: string; fromBlock: string };
  if (d.chainId !== CHAIN_ID) throw new Error(`the deployment record is for chain ${d.chainId}`);
  if (!/^\d+$/.test(d.fromBlock) || !Number.isSafeInteger(Number(d.fromBlock))) throw new Error("Invalid deployment block.");
  return { pad: getAddress(d.ostraPad), fromBlock: Number(d.fromBlock) };
}

async function clients(): Promise<{ client: PublicClient; logsClient: PublicClient; rpc: string }> {
  const rpcFile = process.env.OSTRA_RECORD_RPC_URL_FILE;
  const rpc = process.env.OSTRA_RECORD_RPC_URL || (rpcFile ? privateFile(rpcFile, "the RPC URL file") : "");
  if (!rpc) throw new Error("Set OSTRA_RECORD_RPC_URL or OSTRA_RECORD_RPC_URL_FILE.");
  secret(rpc);
  const logsRpc = process.env.OSTRA_RECORD_LOGS_RPC || rpc;
  secret(logsRpc);
  const t = (url: string) => http(url, { retryCount: 6, retryDelay: 2_000, timeout: 60_000 });
  // Fewer retries for log queries: a range the node refuses is halved (chain.ts logsOf) rather than retried long.
  const tl = (url: string) => http(url, { retryCount: 2, retryDelay: 2_000, timeout: 60_000 });
  const out = {
    client: createPublicClient({ transport: t(rpc) }) as PublicClient,
    logsClient: createPublicClient({ transport: tl(logsRpc) }) as PublicClient,
    rpc,
  };
  for (const [name, c] of [["reads", out.client], ["logs", out.logsClient]] as const) {
    const id = await c.getChainId();
    if (id !== CHAIN_ID) throw new Error(`the ${name} RPC is on chain ${id}, not Robinhood Chain (${CHAIN_ID})`);
  }
  return out;
}

/**
 * Takes the write lock (one pass at a time). A lock left by a process that is gone is moved aside with an atomic
 * rename, so of two passes finding it only one takes it over; the other finds the new lock.
 */
function lock(): () => void {
  const path = process.env.OSTRA_RECORD_LOCK || "/run/orle-pad-record/write.lock";
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      writeFileSync(path, `${process.pid}\n`, { mode: 0o600, flag: "wx" });
      return () => {
        try {
          if (readFileSync(path, "utf8").trim() === String(process.pid)) rmSync(path, { force: true });
        } catch {
          // already gone
        }
      };
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
      let text = "";
      try {
        text = readFileSync(path, "utf8").trim();
      } catch {
        continue;
      }
      const pid = Number(text);
      // Gone only when the process does not exist (ESRCH); EPERM is another user's live process.
      let alive = true;
      try {
        if (!Number.isInteger(pid) || pid <= 0) alive = false;
        else process.kill(pid, 0);
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code === "ESRCH") alive = false;
      }
      if (alive) throw new Error(`another write pass (pid ${pid || "unknown"}) holds ${path}`);
      const aside = `${path}.stale-${process.pid}`;
      try {
        renameSync(path, aside);
      } catch {
        continue; // another pass moved it first
      }
      // What was moved must be the dead pass's lock; a live one (another pass took over in between) goes back.
      let moved = "";
      try {
        moved = readFileSync(aside, "utf8").trim();
      } catch {
        moved = "";
      }
      if (moved !== text) {
        try {
          renameSync(aside, path);
        } catch {
          // it cannot be put back: stop rather than run beside it
        }
        throw new Error(`another write pass took ${path} over while this one did`);
      }
      rmSync(aside, { force: true });
    }
  }
  throw new Error(`cannot take ${path}`);
}

function keyFile(): string {
  const path = process.env.OSTRA_RECORD_KEY_FILE;
  if (!path) throw new Error("Set OSTRA_RECORD_KEY_FILE to your writer's key file.");
  return path;
}

function hiddenList(): () => ReadonlySet<string> | null {
  const files = (process.env.OSTRA_RECORD_HIDE ?? "").split(",").map((f) => f.trim()).filter((f) => f !== "");
  return () => hiddenFromFiles(files);
}

function gateways(): string[] {
  const list = (process.env.OSTRA_RECORD_IPFS || "http://127.0.0.1:4800/v1/ipfs/").split(",").map((g) => g.trim()).filter((g) => g !== "");
  if (list.length === 0 || list.some((g) => !/^https?:\/\/[^\s,]+\/$/.test(g))) throw new Error("OSTRA_RECORD_IPFS must be comma-separated http(s) URLs ending in /");
  return list;
}

async function main(): Promise<number> {
  const [cmd, ...rest] = process.argv.slice(2);
  if (cmd === "key") {
    const path = keyFile();
    let created = false;
    try {
      statSync(path);
    } catch {
      writeFileSync(path, `${generatePrivateKey()}\n`, { mode: 0o600, flag: "wx" });
      created = true;
    }
    const account = privateKeyToAccount(privateFile(path, "the writer's key") as `0x${string}`);
    say(JSON.stringify({ writer: account.address, keyFile: path, created }));
    return 0;
  }
  if (cmd === "write") {
    const d = deployment();
    const dry = rest.includes("--dry");
    const only: string[] = [];
    for (let i = 0; i < rest.length; i++) if (rest[i] === "--agent" && rest[i + 1] !== undefined) only.push(rest[++i]!);
    const unlock = lock();
    try {
      const { client, logsClient, rpc } = await clients();
      const account = privateKeyToAccount(privateFile(keyFile(), "the writer's key") as `0x${string}`);
      const wallet = createWalletClient({ account, transport: http(rpc, { retryCount: 0, timeout: 60_000 }) });
      const r = await writePass(
        { client, logsClient, ipfs: gateways(), wallet, account, pad: d.pad, padFrom: d.fromBlock, listings: indexListings(process.env.OSTRA_RECORD_LISTINGS_URL || "http://127.0.0.1:4900/api/v1/pad/listings"), hidden: hiddenList(), log },
        { dry, ...(only.length === 0 ? {} : { only }) },
      );
      say(JSON.stringify(r, null, 2));
      return r.outcomes.some((o) => o.status === "refused") ? 1 : 0;
    } finally {
      unlock();
    }
  }
  if (cmd === "verify") {
    const id = rest[0];
    if (id === undefined || !/^[0-9]{1,30}$/.test(id)) throw new Error("verify <agentId> [--writer 0x...]");
    const wi = rest.indexOf("--writer");
    const writer = wi >= 0 ? rest[wi + 1] : process.env.OSTRA_RECORD_WRITER;
    if (!writer || !isAddress(writer)) throw new Error("Set OSTRA_RECORD_WRITER or pass --writer with the writer's address.");
    const d = deployment();
    const { client, logsClient } = await clients();
    const v = await verifyRecord({ client, logsClient, pad: d.pad, padFrom: d.fromBlock, agentId: BigInt(id), writer: getAddress(writer) });
    say(JSON.stringify(v, null, 2));
    return v.statements.length === 0 && v.problems.length === 0 ? 2 : v.ok ? 0 : 1;
  }
  throw new Error("commands: key | write [--dry] [--agent <id>] | verify <agentId> [--writer 0x...]");
}

main().then(
  (code) => process.exit(code),
  (err) => {
    console.error(scrub((err as Error).message));
    process.exit(1);
  },
);
