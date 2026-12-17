// Reads a report into one headline: what happened to the exchange.
import type { ModelEvent, Packet, Report } from "./model";

export type Outcome = "passed" | "blocked" | "frozen" | "reset";

export interface Verdict {
  outcome: Outcome;
  title: string;
  detail: string;
  rule?: ModelEvent;
  /** Index of the first packet the box did not pass, if any. */
  firstHit: number;
  passed: number;
  delivered: number;
}

const DATA_FREE = new Set(["SYN", "SYN/ACK", "ACK", "FIN", "RST"]);

function carriesData(p: Packet): boolean {
  return !DATA_FREE.has(p.note.split(" ")[0].replace(/,$/, ""));
}

export function readVerdict(report: Report): Verdict {
  const packets = report.packets;
  const firstHit = packets.findIndex((p) => p.verdict !== "pass");
  const passed = packets.filter((p) => p.verdict === "pass").length;
  const delivered = packets.filter((p) => p.verdict === "pass" && carriesData(p)).length;
  const rule = report.events.find((e) => e.kind === "triggered");
  const base = { firstHit, passed, delivered, rule };

  if (firstHit < 0) {
    const spared = report.events.find((e) => e.kind === "spared");
    return {
      ...base,
      outcome: "passed",
      title: "Passed",
      detail: spared ? spared.message : `All ${packets.length} packets went through untouched.`,
    };
  }
  const hit = packets[firstHit];
  if (hit.verdict === "rewrite") {
    return {
      ...base,
      outcome: "reset",
      title: "Reset",
      detail: `Packet ${firstHit + 1} became an RST/ACK: ${hit.note}.`,
    };
  }
  const before = packets.slice(0, firstHit).filter(carriesData).length;
  if (before >= 6) {
    return {
      ...base,
      outcome: "frozen",
      title: `Frozen after ${before} data packets`,
      detail: `The flow went silent at packet ${firstHit + 1}; nothing more passed either way.`,
    };
  }
  return { ...base, outcome: "blocked", title: "Blocked", detail: `Dropped from packet ${firstHit + 1}: ${hit.note}.` };
}

export const OUTCOME_STYLE: Record<Outcome, { text: string; bg: string; ring: string }> = {
  passed: { text: "text-emerald-600 dark:text-emerald-500", bg: "bg-emerald-500", ring: "ring-emerald-500/40" },
  blocked: { text: "text-destructive", bg: "bg-destructive", ring: "ring-destructive/40" },
  frozen: { text: "text-sky-600 dark:text-sky-400", bg: "bg-sky-400", ring: "ring-sky-400/40" },
  reset: { text: "text-amber-600 dark:text-amber-400", bg: "bg-amber-400", ring: "ring-amber-400/40" },
};
