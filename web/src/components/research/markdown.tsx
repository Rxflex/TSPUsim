import { useMemo, type ComponentProps } from "react";
import Markdown from "react-markdown";
import { Link } from "react-router";
import rehypeSlug from "rehype-slug";
import remarkGfm from "remark-gfm";
import { useI18n } from "@/i18n";
import { linkTarget } from "@/lib/docs/links";

function Table({ node: _node, ...rest }: ComponentProps<"table"> & { node?: unknown }) {
  return (
    <div className="not-prose my-6 overflow-x-auto rounded-lg border border-border">
      <table
        {...rest}
        className="w-full text-sm [&_td]:px-3 [&_td]:py-2 [&_td]:align-top [&_th]:px-3 [&_th]:py-2 [&_th]:text-left [&_th]:font-medium [&_thead]:bg-muted/50 [&_tr]:border-b [&_tr]:border-border [&_tbody_tr:last-child]:border-0 [&_code]:font-mono [&_code]:text-[0.85em] [&_a]:text-primary [&_a]:underline-offset-2 hover:[&_a]:underline"
      />
    </div>
  );
}

/** A study page, styled for reading, with its links kept inside the site. */
export function StudyMarkdown({ source, path }: { source: string; path: string }) {
  const { lang } = useI18n();

  const components = useMemo(() => {
    function Anchor({ href = "", children, node: _node, ...rest }: ComponentProps<"a"> & { node?: unknown }) {
      const target = linkTarget(href, path, lang);
      if ("route" in target) return <Link to={target.route}>{children}</Link>;
      return (
        <a {...rest} href={target.href} target="_blank" rel="noreferrer">
          {children}
        </a>
      );
    }
    return { a: Anchor, table: Table };
  }, [path, lang]);

  return (
    <div className="prose prose-neutral max-w-none dark:prose-invert prose-headings:scroll-mt-20 prose-headings:font-semibold prose-headings:tracking-tight prose-a:text-primary prose-a:underline-offset-2 prose-code:font-mono prose-code:text-[0.875em] prose-code:before:content-none prose-code:after:content-none prose-pre:border prose-pre:border-border prose-pre:bg-muted/40 prose-pre:text-foreground">
      <Markdown remarkPlugins={[remarkGfm]} rehypePlugins={[rehypeSlug]} components={components}>
        {source}
      </Markdown>
    </div>
  );
}
