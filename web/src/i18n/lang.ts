// The language comes from the first part of the route: #/en/... or #/ru/...
export const LANGS = ["en", "ru"] as const;
export type Lang = (typeof LANGS)[number];

const KEY = "lang";

export function isLang(value: string | undefined): value is Lang {
  return LANGS.includes(value as Lang);
}

/** The saved choice, else the browser's language. */
export function preferredLang(): Lang {
  const saved = localStorage.getItem(KEY) ?? undefined;
  if (isLang(saved)) return saved;
  return navigator.language.toLowerCase().startsWith("ru") ? "ru" : "en";
}

export function rememberLang(lang: Lang) {
  localStorage.setItem(KEY, lang);
  document.documentElement.lang = lang;
}
