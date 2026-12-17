import { Badge } from "@/components/ui/badge";
import type { ModelEvent } from "@/lib/model";
import { useI18n } from "@/i18n";

const BAD = new Set(["triggered", "enforced", "banned", "fragment-dropped", "overload"]);
const QUIET = new Set(["observed", "inspection-stopped", "spared", "role-confused"]);

function variant(kind: string) {
  if (BAD.has(kind)) return "destructive" as const;
  if (QUIET.has(kind)) return "secondary" as const;
  return "outline" as const;
}

export function Timeline({ events }: { events: ModelEvent[] }) {
  const { t } = useI18n();
  return (
    <ol className="relative grid border-l border-border">
      {events.map((e, i) => (
        <li
          key={i}
          className="relative grid gap-1 py-3 pl-5 text-sm sm:grid-cols-[4.5rem_10rem_minmax(0,1fr)] sm:gap-3 sm:pl-6"
        >
          <span
            className={`absolute top-4.5 -left-[5px] size-2.5 rounded-full border-2 border-background ${BAD.has(e.kind) ? "bg-destructive" : "bg-primary/60"}`}
            aria-hidden
          />
          <span className="font-mono text-muted-foreground">{e.at.toFixed(3)}</span>
          <Badge variant={variant(e.kind)} className="h-fit">
            {e.kind.replace(/-/g, " ")}
          </Badge>
          <div className="grid min-w-0 gap-1">
            <span className="font-mono text-xs text-muted-foreground [overflow-wrap:anywhere]">{e.flow}</span>
            <span>{e.message}</span>
            {e.rule && (
              <span className="text-xs text-muted-foreground">
                {t.pg.verdict.rule} {e.rule}
                {e.reference ? ` · ${e.reference}` : ""}
              </span>
            )}
          </div>
        </li>
      ))}
    </ol>
  );
}
