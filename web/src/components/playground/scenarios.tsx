import type { Playground } from "@/hooks/use-playground";
import { PRESET_GROUPS, type Expect } from "@/lib/presets";
import { cn } from "@/lib/utils";
import { useI18n } from "@/i18n";

const EXPECT: Record<Expect, string> = {
  passes: "text-emerald-600 dark:text-emerald-500 border-emerald-500/40",
  blocked: "text-destructive border-destructive/30",
  frozen: "text-sky-600 dark:text-sky-400 border-sky-500/40",
  reset: "text-amber-600 dark:text-amber-400 border-amber-500/40",
};

export function Scenarios({ pg }: { pg: Playground }) {
  const { t } = useI18n();
  return (
    <div className="grid gap-6 lg:grid-cols-3">
      {PRESET_GROUPS.map((group) => (
        <div key={group.id} className="grid content-start gap-2" role="group" aria-label={t.pg.groups[group.id]}>
          <p className="text-xs uppercase tracking-wider text-muted-foreground">{t.pg.groups[group.id]}</p>
          {group.presets.map((p) => (
            <button
              key={p.id}
              type="button"
              disabled={!pg.ready}
              onClick={() => pg.applyPreset(p.id)}
              aria-pressed={pg.preset === p.id}
              className={cn(
                "group grid gap-1 rounded-lg border border-border bg-card/60 px-3 py-2.5 text-left transition-colors",
                "hover:border-primary/50 hover:bg-card focus-visible:outline-2 focus-visible:outline-ring disabled:opacity-50",
                pg.preset === p.id && "border-primary bg-primary/5",
              )}
            >
              <span className="flex items-center justify-between gap-2 text-sm font-medium">
                {t.pg.presets[p.id][0]}
                <span
                  className={cn("rounded border px-1.5 py-px text-[10px] uppercase tracking-wider", EXPECT[p.expect])}
                >
                  {t.pg.expect[p.expect]}
                </span>
              </span>
              <span className="text-xs text-muted-foreground">{t.pg.presets[p.id][1]}</span>
            </button>
          ))}
        </div>
      ))}
    </div>
  );
}
