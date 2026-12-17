import { ArrowRight, BookOpen } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { FlickeringGrid } from "@/components/ui/flickering-grid";
import { HyperText } from "@/components/ui/hyper-text";
import { AnimatedSpan, Terminal, TypingAnimation } from "@/components/ui/terminal";
import { Link } from "react-router";
import { useI18n } from "@/i18n";

export function Hero() {
  const { lang, t } = useI18n();
  return (
    <section className="relative isolate overflow-hidden border-b border-border/60">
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
            {t.hero.badge}
          </Badge>
          <HyperText as="h1" className="py-0 text-5xl font-semibold tracking-tight sm:text-6xl" duration={900}>
            TSPUsim
          </HyperText>
          <p className="max-w-xl text-balance text-xl text-foreground/90 sm:text-2xl">{t.hero.tagline}</p>
          <p className="max-w-xl text-pretty text-muted-foreground">{t.hero.lead}</p>
          <div className="flex flex-wrap gap-3">
            <Button size="lg" asChild>
              <Link to={`/${lang}/playground`}>
                {t.hero.play} <ArrowRight />
              </Link>
            </Button>
            <Button size="lg" variant="outline" asChild>
              <Link to={`/${lang}/research`}>
                <BookOpen /> {t.hero.read}
              </Link>
            </Button>
          </div>
        </div>
        <Terminal className="h-auto max-w-none self-center bg-card/80 text-xs shadow-2xl shadow-primary/5 backdrop-blur sm:text-sm">
          <TypingAnimation className="text-muted-foreground">$ python3 probe.py --only disguise</TypingAnimation>
          {t.hero.run.map(([probe, result], i) => (
            <AnimatedSpan
              key={`${lang}-${i}`}
              className="grid grid-cols-[1.25rem_1fr] gap-x-1 sm:grid-cols-[1.25rem_15rem_1fr]"
            >
              <span className={i === 0 ? "text-emerald-500" : "text-destructive"}>{i === 0 ? "✔" : "✖"}</span>
              <span>{probe}</span>
              <span className="col-start-2 text-muted-foreground sm:col-start-auto">{result}</span>
            </AnimatedSpan>
          ))}
          <AnimatedSpan className="pt-2 text-primary">{t.hero.runEnd}</AnimatedSpan>
        </Terminal>
      </div>
    </section>
  );
}
