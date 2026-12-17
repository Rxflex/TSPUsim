import { Laptop, Server, ShieldHalf } from "lucide-react";
import { useRef, type ReactNode, type RefObject } from "react";
import { AnimatedBeam } from "@/components/ui/animated-beam";
import type { Playground } from "@/hooks/use-playground";
import { cn } from "@/lib/utils";
import { OUTCOME_STYLE, readVerdict, type Outcome } from "@/lib/verdict";
import { PacketStrip } from "./packet-strip";
import { useI18n } from "@/i18n";

// SVG stop colours take no CSS variables: the theme primary, spelled out.
const AMBER = "#e0915a";

const BEAM: Record<Outcome | "idle", [string, string]> = {
  idle: [AMBER, "#f5b98a"],
  passed: ["#10b981", "#34d399"],
  frozen: ["#38bdf8", "transparent"],
  reset: ["#fbbf24", "transparent"],
  blocked: ["transparent", "transparent"],
};

function Node({
  nodeRef,
  icon,
  title,
  sub,
  className,
}: {
  nodeRef: RefObject<HTMLDivElement | null>;
  icon: ReactNode;
  title: string;
  sub: string;
  className?: string;
}) {
  return (
    <div className="z-10 flex w-24 flex-col items-center gap-2 text-center sm:w-36">
      <div
        ref={nodeRef}
        className={cn(
          "grid size-14 place-items-center rounded-2xl border border-border bg-card shadow-md sm:size-16",
          className,
        )}
      >
        {icon}
      </div>
      <span className="text-sm font-medium">{title}</span>
      <span className="w-full truncate font-mono text-xs text-muted-foreground" title={sub}>
        {sub}
      </span>
    </div>
  );
}

export function Wire({ pg }: { pg: Playground }) {
  const { t } = useI18n();
  const box = useRef<HTMLDivElement>(null);
  const left = useRef<HTMLDivElement>(null);
  const middle = useRef<HTMLDivElement>(null);
  const right = useRef<HTMLDivElement>(null);
  const verdict = pg.report ? readVerdict(pg.report, t.pg.verdict) : null;
  const state = verdict?.outcome ?? "idle";
  const style = verdict ? OUTCOME_STYLE[verdict.outcome] : null;
  const target =
    pg.mode === "capture"
      ? (pg.capture?.name ?? t.pg.wire.capture)
      : `${pg.exchange.sni || t.pg.wire.noSni}:${pg.exchange.port}`;

  return (
    <div className="grid gap-6 rounded-xl border border-border bg-card/40 p-4 sm:p-6">
      <div ref={box} className="relative flex items-start justify-between px-1 py-2 sm:px-8">
        <Node nodeRef={left} icon={<Laptop className="size-6" />} title={t.pg.wire.subscriber} sub={t.pg.wire.inside} />
        <Node
          nodeRef={middle}
          icon={<ShieldHalf className={cn("size-7", style?.text ?? "text-primary")} />}
          title={t.pg.wire.box}
          sub={pg.profile?.path.replace(/\.toml$/, "") ?? t.pg.wire.loading}
          className={cn("ring-4", style?.ring ?? "ring-primary/20")}
        />
        <Node
          nodeRef={right}
          icon={<Server className={cn("size-6", state === "blocked" && "text-muted-foreground/40")} />}
          title={t.pg.wire.server}
          sub={pg.mode === "capture" ? t.pg.wire.fromCapture : pg.exchange.server}
        />
        <AnimatedBeam
          containerRef={box}
          fromRef={left}
          toRef={middle}
          gradientStartColor={AMBER}
          gradientStopColor="#f5b98a"
          duration={3}
        />
        <AnimatedBeam
          key={state}
          containerRef={box}
          fromRef={middle}
          toRef={right}
          gradientStartColor={BEAM[state][0]}
          gradientStopColor={BEAM[state][1]}
          pathOpacity={state === "blocked" ? 0.06 : 0.2}
          duration={3}
          delay={0.6}
        />
      </div>
      <div className="grid gap-3 border-t border-border pt-5" aria-live="polite">
        {verdict ? (
          <>
            <div className="flex flex-wrap items-baseline gap-x-4 gap-y-1">
              <h3 className={cn("flex items-center gap-2 text-2xl font-semibold", style?.text)}>
                <span className={cn("size-2.5 rounded-full", style?.bg)} aria-hidden />
                {verdict.title}
              </h3>
              <span className="font-mono text-sm text-muted-foreground">{target}</span>
            </div>
            <p className="text-sm">{verdict.detail}</p>
            {verdict.rule && verdict.outcome !== "passed" && (
              <p className="text-sm text-muted-foreground">
                <span className="mr-2 rounded border border-border px-1.5 py-0.5 font-mono text-xs text-foreground">
                  {verdict.rule.rule}
                </span>
                {verdict.rule.message}
              </p>
            )}
            <PacketStrip packets={pg.report!.packets} />
          </>
        ) : (
          <p className="text-sm text-muted-foreground">
            {pg.loadError ? `${t.pg.wire.loadFailed} ${pg.loadError}` : t.pg.wire.idle}
          </p>
        )}
      </div>
    </div>
  );
}
