// Loads a study page and works out which heading a link's anchor points to.
import { useEffect, useState } from "react";
import type { Lang } from "@/i18n";
import { headings, loadPage, type Heading } from "@/lib/docs/load";
import type { Page } from "@/lib/docs/pages";

interface StudyPage {
  source: string;
  toc: Heading[];
  /** Ids of the English headings, in order: links written in English still find the Russian heading. */
  englishIds: string[];
}

export function useStudyPage(page: Page, lang: Lang) {
  const [state, setState] = useState<{ key: string; data?: StudyPage; error?: string }>({ key: "" });
  const key = `${lang}/${page}`;

  useEffect(() => {
    let live = true;
    Promise.all([loadPage(page, lang), lang === "en" ? undefined : loadPage(page, "en")])
      .then(([source, english]) => {
        const toc = headings(source);
        const englishIds = english ? headings(english).map((h) => h.id) : toc.map((h) => h.id);
        if (live) setState({ key, data: { source, toc, englishIds } });
      })
      .catch((e: unknown) => live && setState({ key, error: String(e) }));
    return () => {
      live = false;
    };
  }, [page, lang, key]);

  const current = state.key === key ? state : { key };
  return { data: current.data, error: current.error };
}

/** The id to scroll to for an anchor, which may be the English id on a Russian page. */
export function anchorId(anchor: string, data: StudyPage): string | undefined {
  const id = decodeURIComponent(anchor);
  if (data.toc.some((h) => h.id === id)) return id;
  const index = data.englishIds.indexOf(id);
  return index >= 0 ? data.toc[index]?.id : undefined;
}
