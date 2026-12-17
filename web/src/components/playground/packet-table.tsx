import { Badge } from "@/components/ui/badge";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { Packet, Verdict } from "@/lib/model";
import { useI18n } from "@/i18n";

const MAX_ROWS = 2000;

const VARIANT: Record<Verdict, "outline" | "destructive" | "secondary"> = {
  pass: "outline",
  drop: "destructive",
  rewrite: "secondary",
  held: "secondary",
};

export function PacketTable({ packets }: { packets: Packet[] }) {
  const shown = packets.slice(0, MAX_ROWS);
  const { t } = useI18n();
  return (
    <div className="max-h-[28rem] overflow-auto rounded-md border border-border">
      <Table>
        <TableHeader className="sticky top-0 bg-card">
          <TableRow>
            <TableHead>{t.pg.table.time}</TableHead>
            <TableHead className="w-6">
              <span className="sr-only">{t.pg.table.direction}</span>
            </TableHead>
            <TableHead>{t.pg.table.packet}</TableHead>
            <TableHead className="text-right">{t.pg.table.bytes}</TableHead>
            <TableHead>{t.pg.table.box}</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {shown.map((p, i) => {
            return (
              <TableRow key={i}>
                <TableCell className="font-mono text-muted-foreground">{p.at.toFixed(3)}</TableCell>
                <TableCell className="text-muted-foreground" title={p.upstream ? t.pg.table.up : t.pg.table.down}>
                  {p.upstream ? "→" : "←"}
                </TableCell>
                <TableCell className="min-w-64 whitespace-normal">{p.note}</TableCell>
                <TableCell className="text-right font-mono tabular-nums">{p.size}</TableCell>
                <TableCell>
                  <Badge variant={VARIANT[p.verdict]}>{t.pg.table[p.verdict]}</Badge>
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
      {packets.length > MAX_ROWS && (
        <p className="p-3 text-xs text-muted-foreground">
          First {MAX_ROWS} of {packets.length} shown.
        </p>
      )}
    </div>
  );
}
