import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import type { Playground } from "@/hooks/use-playground";
import type { Exchange } from "@/lib/model";

type TextKey = "server" | "fake_sni";
type NumberKey = "split" | "record_split" | "server_bytes" | "client_bytes";
type FlagKey = "post_quantum" | "out_of_order" | "ech";

const TEXT: [TextKey, string, string][] = [
  ["server", "Server address", ""],
  ["fake_sni", "Decoy hello SNI", "none"],
];
const NUMBERS: [NumberKey, string][] = [
  ["split", "Split hello after, bytes"],
  ["record_split", "TLS records split after, bytes"],
  ["server_bytes", "Server sends, bytes"],
  ["client_bytes", "Client sends, bytes"],
];
const FLAGS: [FlagKey, string][] = [
  ["post_quantum", "Post-quantum key share (hello spans two packets)"],
  ["out_of_order", "Second half of a split hello first"],
  ["ech", "Offer ECH (the SNI becomes the outer name)"],
];

/** The less common knobs of a crafted exchange, and the clock. */
export function Advanced({ pg }: { pg: Playground }) {
  const ex = pg.exchange;
  const set = <K extends keyof Exchange>(key: K, value: Exchange[K]) => pg.setExchange({ ...ex, [key]: value });

  return (
    <div className="grid gap-4 pt-4 sm:grid-cols-2 lg:grid-cols-4">
      {TEXT.map(([key, label, placeholder]) => (
        <div key={key} className="grid gap-1.5">
          <Label htmlFor={key} className="text-xs text-muted-foreground">
            {label}
          </Label>
          <Input
            id={key}
            value={ex[key]}
            placeholder={placeholder}
            onChange={(e) => set(key, e.target.value.trim())}
            className="font-mono"
          />
        </div>
      ))}
      <div className="grid gap-1.5">
        <Label htmlFor="clock" className="text-xs text-muted-foreground">
          Local time at start
        </Label>
        <Input
          id="clock"
          value={pg.clock}
          onChange={(e) => pg.setClock(e.target.value)}
          placeholder="now, or sat 23:58"
          className="font-mono"
        />
      </div>
      {NUMBERS.map(([key, label]) => (
        <div key={key} className="grid gap-1.5">
          <Label htmlFor={key} className="text-xs text-muted-foreground">
            {label}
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
      {FLAGS.map(([key, label]) => (
        <div key={key} className="flex items-center gap-3 sm:col-span-2 lg:col-span-1">
          <Switch id={key} checked={ex[key]} onCheckedChange={(v) => set(key, v)} />
          <Label htmlFor={key} className="text-xs font-normal">
            {label}
          </Label>
        </div>
      ))}
    </div>
  );
}
