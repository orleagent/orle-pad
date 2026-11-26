// The hidden list: Ostra's own accounts, never written about. It is the Ostrapad board's list (the indexer's
// OSTRA_PAD_HIDE: /var/lib/ostra-stats/own.tsv and /etc/ostra/pad-board-hide.tsv on the VPS), read the way the board
// reads it (indexer pad.ts hiddenListFromFiles): an address at the start of a line counts, other lines are skipped.
// It fails closed: a file that cannot be read, or files that name no address at all, give null, and the writer then
// writes nothing.
import { readFileSync } from "node:fs";

export function hiddenFromFiles(files: string[]): ReadonlySet<string> | null {
  if (files.length === 0) return null;
  const out = new Set<string>();
  try {
    for (const f of files) {
      for (const line of readFileSync(f, "utf8").split("\n")) {
        const m = /^\s*(0x[0-9a-fA-F]{40})\b/.exec(line);
        if (m) out.add((m[1] as string).toLowerCase());
      }
    }
  } catch {
    return null;
  }
  return out.size === 0 ? null : out;
}
