import { Moon, Sun } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, NavLink, useLocation } from "react-router";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/i18n";
import { REPO } from "@/lib/links";
import { cn } from "@/lib/utils";
import { GithubIcon } from "./github-icon";

const LINKS = ["playground", "research", "probes"] as const;

function NavLinks({ className }: { className?: string }) {
  const { lang, t } = useI18n();
  return (
    <div className={cn("items-center gap-1 text-sm", className)}>
      {LINKS.map((key) => (
        <NavLink
          key={key}
          to={`/${lang}/${key}`}
          className={({ isActive }) =>
            cn(
              "shrink-0 rounded-md px-3 py-1.5 text-muted-foreground transition-colors hover:text-foreground",
              isActive && "bg-muted text-foreground",
            )
          }
        >
          {t.nav[key]}
        </NavLink>
      ))}
    </div>
  );
}

export function Nav() {
  const { lang, t } = useI18n();
  const { pathname, hash } = useLocation();
  const [dark, setDark] = useState(() => document.documentElement.classList.contains("dark"));
  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    localStorage.setItem("theme", dark ? "dark" : "light");
  }, [dark]);

  const other = lang === "en" ? "ru" : "en";
  const switched = pathname.replace(/^\/(en|ru)/, `/${other}`) + hash;

  return (
    <header className="sticky top-0 z-40 border-b border-border/60 bg-background/85 backdrop-blur">
      <nav className="mx-auto flex h-14 max-w-7xl items-center gap-4 px-4 sm:px-6" aria-label="Main">
        <Link to={`/${lang}`} className="flex items-center gap-2 font-semibold tracking-tight">
          <span className="size-2 rounded-full bg-primary shadow-[0_0_12px] shadow-primary" aria-hidden />
          TSPUsim
        </Link>
        <NavLinks className="hidden md:flex" />
        <div className="ml-auto flex items-center gap-1">
          <Button variant="ghost" size="sm" asChild>
            <Link to={switched} aria-label={t.nav.language} hrefLang={other} className="font-mono uppercase">
              {other}
            </Link>
          </Button>
          <Button variant="ghost" size="icon" asChild>
            <a href={REPO} aria-label={t.nav.repo}>
              <GithubIcon />
            </a>
          </Button>
          <Button variant="ghost" size="icon" onClick={() => setDark((d) => !d)} aria-label={t.nav.theme}>
            {dark ? <Sun /> : <Moon />}
          </Button>
        </div>
      </nav>
      <NavLinks className="flex overflow-x-auto border-t border-border/60 px-2 py-1.5 md:hidden" />
    </header>
  );
}
