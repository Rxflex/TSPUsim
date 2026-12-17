import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import type { Packet } from "@/lib/model";
import { cn } from "@/lib/utils";

const MAX = 240;
const COLOR = {
  pass: "bg-emerald-500/80",
  drop: "bg-destructive",
  rewrite: "bg-amber-400",
  held: "bg-muted-foreground",
};

/** Every packet as a cell: upper row from the subscriber, lower row back. */
export function PacketStrip({ packets }: { packets: Packet[] }) {
  const shown = packets.slice(0, MAX);
  return (
    <div className="grid gap-1.5">
      <div
        className="flex flex-wrap gap-[3px]"
        role="img"
        aria-label={`${packets.length} packets, coloured by verdict`}
      >
        {shown.map((p, i) => (
          <Tooltip key={i}>
            <TooltipTrigger asChild>
              <span
                className={cn(
                  "h-4 w-2 rounded-[2px]",
                  COLOR[p.verdict] ?? COLOR.held,
                  p.upstream ? "self-start" : "translate-y-1.5 opacity-80",
                )}
              />
            </TooltipTrigger>
            <TooltipContent>
              #{i + 1} {p.upstream ? "→" : "←"} {p.note} · {p.verdict}
            </TooltipContent>
          </Tooltip>
        ))}
      </div>
      <p className="pt-1.5 text-xs text-muted-foreground">
        {packets.length} packets{packets.length > MAX ? `, first ${MAX} shown` : ""} · raised cells from the subscriber,
        lowered back to it · green passed, red dropped, amber RST/ACK
      </p>
    </div>
  );
}
