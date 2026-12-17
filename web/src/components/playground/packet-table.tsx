import { Badge } from "@/components/ui/badge";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import type { Packet, Verdict } from "@/lib/model";

const MAX_ROWS = 2000;

const VERDICT: Record<Verdict, { label: string; variant: "outline" | "destructive" | "secondary" }> = {
  pass: { label: "passed", variant: "outline" },
  drop: { label: "dropped", variant: "destructive" },
  rewrite: { label: "RST/ACK", variant: "secondary" },
  held: { label: "held", variant: "secondary" },
};

export function PacketTable({ packets }: { packets: Packet[] }) {
  const shown = packets.slice(0, MAX_ROWS);
  return (
    <div className="max-h-[28rem] overflow-auto rounded-md border border-border">
      <Table>
        <TableHeader className="sticky top-0 bg-card">
          <TableRow>
            <TableHead>Time</TableHead>
            <TableHead className="w-6">
              <span className="sr-only">Direction</span>
            </TableHead>
            <TableHead>Packet</TableHead>
            <TableHead className="text-right">Bytes</TableHead>
            <TableHead>Box</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {shown.map((p, i) => {
            const v = VERDICT[p.verdict] ?? VERDICT.held;
            return (
              <TableRow key={i}>
                <TableCell className="font-mono text-muted-foreground">{p.at.toFixed(3)}</TableCell>
                <TableCell
                  className="text-muted-foreground"
                  title={p.upstream ? "from the subscriber" : "to the subscriber"}
                >
                  {p.upstream ? "→" : "←"}
                </TableCell>
                <TableCell className="min-w-64 whitespace-normal">{p.note}</TableCell>
                <TableCell className="text-right font-mono tabular-nums">{p.size}</TableCell>
                <TableCell>
                  <Badge variant={v.variant}>{v.label}</Badge>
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
