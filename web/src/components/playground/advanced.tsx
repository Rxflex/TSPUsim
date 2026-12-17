import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import type { Playground } from "@/hooks/use-playground";
import type { Exchange } from "@/lib/model";
import { useI18n } from "@/i18n";

type TextKey = "server" | "fake_sni";
type NumberKey = "split" | "record_split" | "server_bytes" | "client_bytes";
type FlagKey = "post_quantum" | "out_of_order" | "ech";

const TEXT: TextKey[] = ["server", "fake_sni"];
const NUMBERS: NumberKey[] = ["split", "record_split", "server_bytes", "client_bytes"];
const FLAGS: FlagKey[] = ["post_quantum", "out_of_order", "ech"];

/** The less common knobs of a crafted exchange, and the clock. */
export function Advanced({ pg }: { pg: Playground }) {
  const ex = pg.exchange;
  const { t } = useI18n();
  const set = <K extends keyof Exchange>(key: K, value: Exchange[K]) => pg.setExchange({ ...ex, [key]: value });

  return (
    <div className="grid gap-4 pt-4 sm:grid-cols-2 lg:grid-cols-4">
      {TEXT.map((key) => (
        <div key={key} className="grid gap-1.5">
          <Label htmlFor={key} className="text-xs text-muted-foreground">
            {t.pg.advanced[key]}
          </Label>
          <Input
            id={key}
            value={ex[key]}
            placeholder={key === "fake_sni" ? t.pg.advanced.none : ""}
            onChange={(e) => set(key, e.target.value.trim())}
            className="font-mono"
          />
        </div>
      ))}
      <div className="grid gap-1.5">
        <Label htmlFor="clock" className="text-xs text-muted-foreground">
          {t.pg.advanced.clock}
        </Label>
        <Input
          id="clock"
          value={pg.clock}
          onChange={(e) => pg.setClock(e.target.value)}
          placeholder={t.pg.advanced.clockHint}
          className="font-mono"
        />
      </div>
      {NUMBERS.map((key) => (
        <div key={key} className="grid gap-1.5">
          <Label htmlFor={key} className="text-xs text-muted-foreground">
            {t.pg.advanced[key]}
          </Label>
          <Input
            id={key}
            type="number"
            min={0}
            value={ex[key]}
            onChange={(e) => set(key, Number(e.target.value) || 0)}
            className="font-mono"
          />
        </div>
      ))}
      {FLAGS.map((key) => (
        <div key={key} className="flex items-center gap-3 sm:col-span-2 lg:col-span-1">
          <Switch id={key} checked={ex[key]} onCheckedChange={(v) => set(key, v)} />
          <Label htmlFor={key} className="text-xs font-normal">
            {t.pg.advanced[key]}
          </Label>
        </div>
      ))}
    </div>
  );
}
