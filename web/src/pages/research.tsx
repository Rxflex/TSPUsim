import { ExternalLink } from "lucide-react";
import { useEffect, useRef } from "react";
import { Link, NavLink, useLocation, useParams } from "react-router";
import { StudyMarkdown } from "@/components/research/markdown";
import { anchorId, useStudyPage } from "@/hooks/use-study-page";
import { useI18n } from "@/i18n";
import { REPO } from "@/lib/links";
import { isPage, PAGES, routeOf, sourcePath, type Page } from "@/lib/docs/pages";
import { cn } from "@/lib/utils";

function Chapters({ current }: { current: Page }) {
  const { lang, t } = useI18n();
  const active = useRef<HTMLAnchorElement>(null);
  // On narrow screens the chapters scroll sideways: keep the open one in view.
  useEffect(() => {
    active.current?.scrollIntoView({ block: "nearest", inline: "center" });
  }, [current]);
  return (
    <nav
      aria-label={t.research.chapters}
      className="flex gap-1 overflow-x-auto pb-2 lg:grid lg:overflow-visible lg:pb-0"
    >
      <p className="hidden px-3 pb-2 text-xs uppercase tracking-wider text-muted-foreground lg:block">
        {t.research.chapters}
      </p>
      {PAGES.map((page) => (
        <NavLink
          key={page}
          ref={page === current ? active : undefined}
          to={`/${lang}/${routeOf(page)}`}
          end
          className={cn(
            "shrink-0 rounded-md px-3 py-1.5 text-sm text-muted-foreground transition-colors hover:bg-muted hover:text-foreground",
            page === current && "bg-primary/10 font-medium text-primary hover:bg-primary/10 hover:text-primary",
          )}
        >
          {t.research.pages[page]}
        </NavLink>
      ))}
    </nav>
  );
}

export function ResearchPage({ fixed }: { fixed?: Page }) {
  const params = useParams();
  const { lang, t } = useI18n();
  const { hash } = useLocation();
  const page: Page | undefined =
    fixed ?? (params.page === undefined ? "README" : isPage(params.page) ? params.page : undefined);
  const { data, error } = useStudyPage(page ?? "README", lang);

  useEffect(() => {
    if (!data) return;
    const id = hash ? anchorId(hash.slice(1), data) : undefined;
    const target = id ? document.getElementById(id) : null;
    if (target) target.scrollIntoView();
    else window.scrollTo(0, 0);
  }, [data, hash]);

  if (!page) return <p className="mx-auto max-w-7xl px-4 py-20 text-muted-foreground">{t.research.missing}</p>;
  const path = sourcePath(page, lang);
  const toc = data?.toc.filter((h) => h.depth === 2) ?? [];

  return (
    <div className="mx-auto grid max-w-7xl grid-cols-[minmax(0,1fr)] gap-8 px-4 py-10 sm:px-6 lg:grid-cols-[13rem_minmax(0,1fr)] xl:grid-cols-[13rem_minmax(0,1fr)_14rem]">
      <aside className="min-w-0 lg:sticky lg:top-20 lg:self-start">
        <Chapters current={page} />
      </aside>
      <article className="min-w-0 max-w-3xl">
        {error && <p className="text-destructive">{error}</p>}
        {data ? (
          <StudyMarkdown source={data.source} path={path} />
        ) : (
          !error && <p className="text-muted-foreground">{t.research.loading}</p>
        )}
        <a
          href={`${REPO}/blob/main/${path}`}
          target="_blank"
          rel="noreferrer"
          className="mt-12 inline-flex items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground"
        >
          <ExternalLink className="size-4" /> {t.research.source}
        </a>
      </article>
      <aside className="hidden xl:sticky xl:top-20 xl:block xl:self-start">
        {toc.length > 0 && (
          <nav aria-label={t.research.onPage} className="grid gap-1 border-l border-border pl-4 text-sm">
            <p className="pb-1 text-xs uppercase tracking-wider text-muted-foreground">{t.research.onPage}</p>
            {toc.map((h) => (
              <Link
                key={h.id}
                to={{ hash: h.id }}
                className={cn(
                  "py-0.5 text-muted-foreground transition-colors hover:text-foreground",
                  decodeURIComponent(hash) === `#${h.id}` && "text-primary",
                )}
              >
                {h.text}
              </Link>
            ))}
          </nav>
        )}
      </aside>
    </div>
  );
}
