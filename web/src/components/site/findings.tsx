import { ArrowRight } from "lucide-react";
import { MagicCard } from "@/components/ui/magic-card";
import { NumberTicker } from "@/components/ui/number-ticker";
import { Link } from "react-router";
import { useI18n } from "@/i18n";

const STATS = [
  { value: 25, suffix: "" },
  { value: 2, suffix: "" },
  { value: 3, suffix: "" },
  { value: 20, suffix: "+" },
];

// Study pages behind the cards, in the order of the dictionary's cards.
const LINKS = [
  "research/blocking",
  "research/parsing",
  "research/hosting",
  "research/hosting#borrowed-names-on-foreign-hosting",
  "research/hosting#names-that-lift-the-freeze",
  "research/classifier#vpn-protocols",
];

export function Findings() {
  const { lang, t } = useI18n();
  return (
    <section className="mx-auto max-w-7xl px-4 py-20 sm:px-6">
      <div className="mb-10 max-w-2xl">
        <p className="mb-2 text-sm text-primary">{t.findings.kicker}</p>
        <h2 className="text-3xl font-semibold tracking-tight sm:text-4xl">{t.findings.title}</h2>
        <p className="mt-3 text-muted-foreground">{t.findings.lead}</p>
      </div>
      <dl className="mb-12 grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-border bg-border lg:grid-cols-4">
        {STATS.map((s, i) => (
          <div key={i} className="flex flex-col gap-2 bg-card p-5">
            <dd className="text-4xl font-semibold tabular-nums text-primary">
              <NumberTicker value={s.value} className="text-primary" />
              {s.suffix}
            </dd>
            <dt className="text-sm text-muted-foreground">{t.findings.stats[i]}</dt>
          </div>
        ))}
      </dl>
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {t.findings.cards.map(([title, body], i) => (
          <Link
            key={title}
            to={`/${lang}/${LINKS[i]}`}
            className="group rounded-xl focus-visible:outline-2 focus-visible:outline-ring"
          >
            <MagicCard className="h-full rounded-xl" gradientColor="oklch(0.72 0.13 50 / 0.12)">
              <div className="flex h-full flex-col gap-2 p-5">
                <h3 className="flex items-start justify-between gap-3 font-medium">
                  {title}
                  <ArrowRight className="size-4 shrink-0 text-muted-foreground transition-colors group-hover:text-primary" />
                </h3>
                <p className="text-sm text-muted-foreground">{body}</p>
              </div>
            </MagicCard>
          </Link>
        ))}
      </div>
    </section>
  );
}
