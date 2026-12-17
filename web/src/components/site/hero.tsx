import { ArrowRight, BookOpen } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { FlickeringGrid } from "@/components/ui/flickering-grid";
import { HyperText } from "@/components/ui/hyper-text";
import { AnimatedSpan, Terminal, TypingAnimation } from "@/components/ui/terminal";
import { STUDY } from "@/lib/links";

// Lines of a real probe run (December 2026), server address left out.
const RUN: [string, string, boolean][] = [
  ["TLS  www.samsung.com", "300000 B, never frozen", true],
  ["TLS  www.microsoft.com", "hello dropped", false],
  ["TLS  own name (SelfSteal)", "frozen after 18 records", false],
  ["TLS  no SNI", "frozen after 18 records", false],
  ["QUIC dl.google.com", "Initial dropped", false],
  ["UDP  40 datagrams", "12 echoed, then silence", false],
];

export function Hero() {
  return (
    <section id="top" className="relative isolate overflow-hidden border-b border-border/60">
      <FlickeringGrid
        className="absolute inset-0 -z-10 motion-reduce:hidden [mask-image:radial-gradient(ellipse_at_top_left,black,transparent_70%)]"
        color="oklch(0.72 0.13 50)"
        squareSize={3}
        gridGap={7}
        maxOpacity={0.22}
        flickerChance={0.08}
      />
      <div className="mx-auto grid max-w-7xl items-center gap-12 px-4 py-20 sm:px-6 lg:grid-cols-[1.1fr_1fr] lg:py-28">
        <div className="flex flex-col items-start gap-6">
          <Badge variant="outline" className="gap-2 border-primary/40 text-primary">
            <span className="size-1.5 rounded-full bg-primary" aria-hidden />
            Open research · GPL-3.0
          </Badge>
          <HyperText as="h1" className="py-0 text-5xl font-semibold tracking-tight sm:text-6xl" duration={900}>
            TSPUsim
          </HyperText>
          <p className="max-w-xl text-balance text-xl text-foreground/90 sm:text-2xl">
            What the Russian ТСПУ reads in your traffic, and what it does about it.
          </p>
          <p className="max-w-xl text-pretty text-muted-foreground">
            A model of the box in Rust, calibrated on field measurements from a datacenter line in Russia. Send a
            crafted handshake or a capture through it, right in this page, and see every decision with its source.
          </p>
          <div className="flex flex-wrap gap-3">
            <Button size="lg" asChild>
              <a href="#playground">
                Open the playground <ArrowRight />
              </a>
            </Button>
            <Button size="lg" variant="outline" asChild>
              <a href={`${STUDY}/README.md`}>
                <BookOpen /> Read the field study
              </a>
            </Button>
          </div>
        </div>
        <Terminal className="h-auto max-w-none self-center bg-card/80 text-xs shadow-2xl shadow-primary/5 backdrop-blur sm:text-sm">
          <TypingAnimation className="text-muted-foreground">$ python3 probe.py --only disguise</TypingAnimation>
          {RUN.map(([probe, result, ok]) => (
            <AnimatedSpan key={probe} className="grid grid-cols-[1.25rem_1fr] gap-x-1 sm:grid-cols-[1.25rem_15rem_1fr]">
              <span className={ok ? "text-emerald-500" : "text-destructive"}>{ok ? "✔" : "✖"}</span>
              <span>{probe}</span>
              <span className="col-start-2 text-muted-foreground sm:col-start-auto">{result}</span>
            </AnimatedSpan>
          ))}
          <AnimatedSpan className="pt-2 text-primary">One name list decides who gets frozen.</AnimatedSpan>
        </Terminal>
      </div>
    </section>
  );
}
