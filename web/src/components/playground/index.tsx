import { usePlayground } from "@/hooks/use-playground";
import { CommandBar } from "./command-bar";
import { Details } from "./details";
import { Scenarios } from "./scenarios";
import { Wire } from "./wire";

export function PlaygroundSection() {
  const pg = usePlayground();
  return (
    <section id="playground" className="scroll-mt-16 border-t border-border/60 bg-muted/20">
      <div className="mx-auto grid max-w-7xl gap-8 px-4 py-20 sm:px-6">
        <div className="max-w-2xl">
          <p className="mb-2 text-sm text-primary">Playground</p>
          <h2 className="text-3xl font-semibold tracking-tight sm:text-4xl">Send traffic through the box</h2>
          <p className="mt-3 text-muted-foreground">
            The model runs in this page as WebAssembly. Start from a measured scenario, then change the name, the
            transport or the profile and watch the verdict move.
          </p>
        </div>
        <Scenarios pg={pg} />
        <div className="grid gap-4">
          <CommandBar pg={pg} />
          <Wire pg={pg} />
        </div>
        <Details pg={pg} />
      </div>
    </section>
  );
}
