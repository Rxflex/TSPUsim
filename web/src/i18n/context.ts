import { createContext, useContext } from "react";
import { en, type Dict } from "./en";
import type { Lang } from "./lang";

export const I18nContext = createContext<{ lang: Lang; t: Dict }>({ lang: "en", t: en });

export function useI18n() {
  return useContext(I18nContext);
}
