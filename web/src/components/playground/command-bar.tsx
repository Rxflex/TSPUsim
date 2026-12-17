import { ChevronDown, Play, SlidersHorizontal } from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from "@/components/ui/collapsible";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { ToggleGroup, ToggleGroupItem } from "@/components/ui/toggle-group";
import type { Mode, Playground } from "@/hooks/use-playground";
import type { Exchange } from "@/lib/model";
import { Advanced } from "./advanced";
import { CaptureDrop } from "./capture-drop";
import { useI18n } from "@/i18n";

const ON = "data-[state=on]:bg-primary/15 data-[state=on]:text-primary";

/** Profile, transport, name and port on one line, like a request bar. */
export function CommandBar({ pg }: { pg: Playground }) {
  const [open, setOpen] = useState(false);
  const { t } = useI18n();
  const ex = pg.exchange;
  const choose = (path: string) => {
    if (pg.edited && !confirm(t.pg.bar.dropEdits)) return;
    pg.chooseProfile(path);
  };

  return (
    <Collapsible
      open={open}
      onOpenChange={setOpen}
      className="rounded-xl border border-border bg-card p-3 shadow-lg shadow-black/10"
    >
      <div className="flex flex-col gap-2 lg:flex-row lg:items-center">
        <ToggleGroup
          type="single"
          variant="outline"
          value={pg.mode}
          onValueChange={(v) => v && pg.setMode(v as Mode)}
          aria-label={t.pg.bar.source}
        >
          <ToggleGroupItem value="craft" className={ON}>
            {t.pg.bar.craft}
          </ToggleGroupItem>
          <ToggleGroupItem value="capture" className={ON}>
            {t.pg.bar.capture}
          </ToggleGroupItem>
        </ToggleGroup>
        <Select value={pg.profile?.path ?? ""} onValueChange={choose} disabled={!pg.ready}>
          <SelectTrigger aria-label={t.pg.bar.profile} className="w-full font-mono lg:w-56">
            <SelectValue placeholder={t.pg.bar.loadingModel} />
          </SelectTrigger>
          <SelectContent>
            {pg.profiles.map((p) => (
              <SelectItem key={p.path} value={p.path}>
                {p.path.replace(/\.toml$/, "")}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {pg.mode === "craft" ? (
          <>
            <ToggleGroup
              type="single"
              variant="outline"
              value={ex.carrier}
              onValueChange={(v) => v && pg.setExchange({ ...ex, carrier: v as Exchange["carrier"] })}
              aria-label={t.pg.bar.transport}
            >
              <ToggleGroupItem value="tcp" className={ON}>
                TLS
              </ToggleGroupItem>
              <ToggleGroupItem value="quic" className={ON}>
                QUIC
              </ToggleGroupItem>
            </ToggleGroup>
            <div className="flex min-w-0 flex-1 items-center rounded-md border border-input bg-background focus-within:ring-2 focus-within:ring-ring/50">
              <span className="pl-3 text-sm text-muted-foreground" aria-hidden>
                sni://
              </span>
              <Input
                aria-label={t.pg.bar.sni}
                value={ex.sni}
                onChange={(e) => pg.setExchange({ ...ex, sni: e.target.value.trim() })}
                onKeyDown={(e) => e.key === "Enter" && pg.run()}
                autoComplete="off"
                spellCheck={false}
                className="min-w-0 border-0 bg-transparent font-mono shadow-none focus-visible:ring-0 dark:bg-transparent"
              />
              <span className="text-sm text-muted-foreground" aria-hidden>
                :
              </span>
              <Input
                aria-label={t.pg.bar.port}
                type="number"
                min={1}
                max={65535}
                value={ex.port}
                onChange={(e) => pg.setExchange({ ...ex, port: Number(e.target.value) || 0 })}
                className="w-20 shrink-0 border-0 bg-transparent font-mono shadow-none focus-visible:ring-0 dark:bg-transparent"
              />
            </div>
          </>
        ) : (
          <p className="flex-1 truncate px-1 text-sm text-muted-foreground">
            {pg.capture ? pg.capture.name : t.pg.bar.noCapture}
          </p>
        )}
        <div className="flex gap-2">
          <CollapsibleTrigger asChild>
            <Button variant="ghost" className="group" aria-label={t.pg.bar.advancedLabel}>
              <SlidersHorizontal />
              <span className="lg:sr-only xl:not-sr-only">{t.pg.bar.advanced}</span>
              <ChevronDown className="transition-transform group-data-[state=open]:rotate-180" />
            </Button>
          </CollapsibleTrigger>
          <Button className="flex-1 lg:flex-none" disabled={!pg.ready} onClick={pg.run}>
            <Play /> {t.pg.bar.run}
          </Button>
        </div>
      </div>
      <CollapsibleContent>{pg.mode === "craft" ? <Advanced pg={pg} /> : null}</CollapsibleContent>
      {pg.mode === "capture" && (
        <div className="pt-3">
          <CaptureDrop pg={pg} />
        </div>
      )}
    </Collapsible>
  );
}
