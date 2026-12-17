// The study pages the site renders, and where each one lives in the repository.
import type { Lang } from "@/i18n";

export const PAGES = ["README", "blocking", "parsing", "classifier", "hosting", "addresses", "probes"] as const;
export type Page = (typeof PAGES)[number];

const STUDY = "docs/field-study";

/** Repository path of a page in one language, e.g. docs/field-study/hosting.ru.md. */
export function sourcePath(page: Page, lang: Lang): string {
  const base = page === "probes" ? "tools/field/README" : `${STUDY}/${page}`;
  return lang === "ru" ? `${base}.ru.md` : `${base}.md`;
}

/** The page a repository path belongs to, in either language. */
export function pageOf(path: string): Page | undefined {
  const base = path.replace(/(\.ru)?\.md$/, "");
  if (base === "tools/field/README") return "probes";
  if (!base.startsWith(`${STUDY}/`)) return undefined;
  const name = base.slice(STUDY.length + 1);
  return PAGES.find((p) => p === name);
}

/** Route of a page, relative to the language prefix. */
export function routeOf(page: Page): string {
  if (page === "probes") return "probes";
  return page === "README" ? "research" : `research/${page}`;
}

export function isPage(value: string | undefined): value is Page {
  return PAGES.includes(value as Page);
}
