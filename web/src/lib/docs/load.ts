// Markdown sources, bundled from the repository and loaded on demand.
import GithubSlugger from "github-slugger";
import type { Lang } from "@/i18n";
import { sourcePath, type Page } from "./pages";

const FILES = import.meta.glob<string>(["../../../../docs/field-study/*.md", "../../../../tools/field/README*.md"], {
  query: "?raw",
  import: "default",
});

const PREFIX = "../../../../";

export function loadPage(page: Page, lang: Lang): Promise<string> {
  const load = FILES[PREFIX + sourcePath(page, lang)];
  return load ? load() : Promise.reject(new Error(`no source for ${page}`));
}

export interface Heading {
  depth: number;
  text: string;
  id: string;
}

/** Headings with the ids GitHub (and rehype-slug) give them. */
export function headings(markdown: string): Heading[] {
  const slugger = new GithubSlugger();
  const out: Heading[] = [];
  let fence = false;
  for (const line of markdown.split("\n")) {
    if (line.startsWith("```")) fence = !fence;
    const m = !fence && /^(#{1,6}) (.+)$/.exec(line);
    if (!m) continue;
    const text = m[2].replace(/\[([^\]]*)\]\([^)]*\)/g, "$1").replace(/[`*]/g, "");
    out.push({ depth: m[1].length, text, id: slugger.slug(text) });
  }
  return out;
}
