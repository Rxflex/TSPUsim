import { usePlayground } from "@/hooks/use-playground";
import { CommandBar } from "./command-bar";
import { Details } from "./details";
import { Scenarios } from "./scenarios";
import { Wire } from "./wire";
import { useI18n } from "@/i18n";

export function PlaygroundSection() {
  const pg = usePlayground();
  const { t } = useI18n();
  return (
    <section id="playground" className="scroll-mt-16">
      <div className="mx-auto grid max-w-7xl gap-8 px-4 py-14 sm:px-6">
        <div className="max-w-2xl">
          <p className="mb-2 text-sm text-primary">{t.pg.kicker}</p>
          <h1 className="text-3xl font-semibold tracking-tight sm:text-4xl">{t.pg.title}</h1>
          <p className="mt-3 text-muted-foreground">{t.pg.lead}</p>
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
