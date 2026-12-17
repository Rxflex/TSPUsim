import { FileUp } from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import type { Playground } from "@/hooks/use-playground";
import { cn } from "@/lib/utils";
import { useI18n } from "@/i18n";

export function CaptureDrop({ pg }: { pg: Playground }) {
  const [over, setOver] = useState(false);
  const { t } = useI18n();
  const take = async (file?: File) => {
    if (file) pg.loadCapture(file.name, new Uint8Array(await file.arrayBuffer()));
  };

  return (
    <div className="grid gap-3">
      <label
        className={cn(
          "grid cursor-pointer place-items-center gap-2 rounded-lg border border-dashed border-border px-4 py-10 text-center text-sm text-muted-foreground transition-colors focus-within:border-ring",
          over && "border-primary bg-primary/5",
        )}
        onDragOver={(e) => {
          e.preventDefault();
          setOver(true);
        }}
        onDragLeave={() => setOver(false)}
        onDrop={(e) => {
          e.preventDefault();
          setOver(false);
          void take(e.dataTransfer.files[0]);
        }}
      >
        <FileUp className="size-6 text-primary" aria-hidden />
        <strong className="font-medium text-foreground">
          {pg.capture ? `${pg.capture.name} (${(pg.capture.bytes.length / 1024).toFixed(1)} KB)` : t.pg.capture.drop}
        </strong>
        <span>
          {t.pg.capture.hint} <code>[network] local</code>.
        </span>
        <input
          type="file"
          accept=".pcap,.pcapng,.cap"
          className="sr-only"
          onChange={(e) => void take(e.target.files?.[0])}
        />
      </label>
      <Button variant="link" className="w-fit px-0" onClick={() => void pg.loadSample()}>
        {t.pg.capture.sample}
      </Button>
    </div>
  );
}
