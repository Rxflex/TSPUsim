import { ArrowRight } from "lucide-react";
import { Link } from "react-router";
import { Findings } from "@/components/site/findings";
import { Hero } from "@/components/site/hero";
import { useI18n } from "@/i18n";

const ROUTES = ["playground", "research", "probes"];

export function HomePage() {
  const { lang, t } = useI18n();
  return (
    <>
      <Hero />
      <Findings />
      <section className="border-t border-border/60 bg-muted/20">
        <div className="mx-auto max-w-7xl px-4 py-16 sm:px-6">
          <h2 className="mb-6 text-2xl font-semibold tracking-tight">{t.sections.title}</h2>
          <div className="grid gap-4 md:grid-cols-3">
            {t.sections.items.map(([title, body], i) => (
              <Link
                key={title}
                to={`/${lang}/${ROUTES[i]}`}
                className="group grid gap-2 rounded-xl border border-border bg-card p-5 transition-colors hover:border-primary/50 focus-visible:outline-2 focus-visible:outline-ring"
              >
                <span className="flex items-center justify-between font-medium">
                  {title}
                  <ArrowRight className="size-4 text-muted-foreground transition-transform group-hover:translate-x-0.5 group-hover:text-primary" />
                </span>
                <span className="text-sm text-muted-foreground">{body}</span>
              </Link>
            ))}
          </div>
        </div>
      </section>
    </>
  );
}
