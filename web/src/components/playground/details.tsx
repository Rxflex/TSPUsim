import { AlertCircle, RotateCcw } from "lucide-react";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import type { Playground } from "@/hooks/use-playground";
import { PacketTable } from "./packet-table";
import { Timeline } from "./timeline";

function Empty() {
  return <p className="py-8 text-center text-sm text-muted-foreground">Run something first.</p>;
}

/** The long view: every decision, every packet, and the profile itself. */
export function Details({ pg }: { pg: Playground }) {
  const report = pg.report;
  return (
    <div className="grid gap-4">
      {pg.error && (
        <Alert variant="destructive">
          <AlertCircle />
          <AlertTitle>Cannot run</AlertTitle>
          <AlertDescription>{pg.error}</AlertDescription>
        </Alert>
      )}
      <Tabs defaultValue="timeline">
        <TabsList>
          <TabsTrigger value="timeline">Timeline{report ? ` · ${report.events.length}` : ""}</TabsTrigger>
          <TabsTrigger value="packets">Packets{report ? ` · ${report.packets.length}` : ""}</TabsTrigger>
          <TabsTrigger value="profile">Profile{pg.edited ? " · edited" : ""}</TabsTrigger>
        </TabsList>
        <TabsContent value="timeline" className="rounded-xl border border-border bg-card p-4">
          {report ? <Timeline events={report.events} /> : <Empty />}
        </TabsContent>
        <TabsContent value="packets" className="rounded-xl border border-border bg-card p-4">
          {report ? <PacketTable packets={report.packets} /> : <Empty />}
        </TabsContent>
        <TabsContent value="profile" className="grid gap-3 rounded-xl border border-border bg-card p-4">
          <p className="text-sm text-muted-foreground">{pg.profile?.description}</p>
          <Textarea
            aria-label="Profile TOML"
            value={pg.text}
            onChange={(e) => pg.editText(e.target.value)}
            spellCheck={false}
            rows={22}
            className="font-mono text-xs leading-relaxed"
          />
          <div className="flex items-center justify-between text-xs text-muted-foreground">
            <span>Edits apply to the next run.</span>
            <Button variant="ghost" size="sm" onClick={pg.resetText} disabled={!pg.edited}>
              <RotateCcw /> Reset
            </Button>
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}
