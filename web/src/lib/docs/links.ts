// Turns a link written for GitHub into a route of the site, or an absolute URL.
import type { Lang } from "@/i18n";
import { REPO } from "@/lib/links";
import { pageOf, routeOf } from "./pages";

export type Target = { route: string } | { href: string };

function resolve(from: string, relative: string): string {
  const parts = from.split("/").slice(0, -1);
  for (const part of relative.split("/")) {
    if (part === "..") parts.pop();
    else if (part && part !== ".") parts.push(part);
  }
  return parts.join("/");
}

/** `from` is the repository path of the page the link sits on. */
export function linkTarget(href: string, from: string, lang: Lang): Target {
  if (/^[a-z]+:/i.test(href)) return { href };
  const [path, anchor] = href.split("#", 2);
  const hash = anchor ? `#${anchor}` : "";
  const file = path ? resolve(from, path) : from;
  const page = pageOf(file);
  // A link to a named translation opens that language; a bare anchor stays in the current one.
  const target = !path ? lang : file.endsWith(".ru.md") ? "ru" : "en";
  if (page) return { route: `/${target}/${routeOf(page)}${hash}` };
  const kind = /\.[a-z0-9]+$/i.test(file) ? "blob" : "tree";
  return { href: `${REPO}/${kind}/main/${file}${hash}` };
}
