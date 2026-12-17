import type { ReactNode } from "react";
import { I18nContext } from "./context";
import { en, type Dict } from "./en";
import type { Lang } from "./lang";
import { ru } from "./ru";

const DICTS: Record<Lang, Dict> = { en, ru };

export function LangProvider({ lang, children }: { lang: Lang; children: ReactNode }) {
  return <I18nContext value={{ lang, t: DICTS[lang] }}>{children}</I18nContext>;
}
