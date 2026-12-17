import { Moon, Sun } from "lucide-react";
import { GithubIcon } from "./github-icon";
import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { REPO } from "@/lib/links";

const LINKS = [
  { href: "#findings", label: "Findings" },
  { href: "#playground", label: "Playground" },
  { href: `${REPO}/tree/main/docs/field-study`, label: "Field study" },
  { href: `${REPO}/tree/main/tools/field`, label: "Probes" },
];

export function Nav() {
  const [dark, setDark] = useState(() => document.documentElement.classList.contains("dark"));
  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    localStorage.setItem("theme", dark ? "dark" : "light");
  }, [dark]);

  return (
    <header className="sticky top-0 z-40 border-b border-border/60 bg-background/80 backdrop-blur">
      <nav className="mx-auto flex h-14 max-w-7xl items-center gap-6 px-4 sm:px-6" aria-label="Main">
        <a href="#top" className="flex items-center gap-2 font-semibold tracking-tight">
          <span className="size-2 rounded-full bg-primary shadow-[0_0_12px] shadow-primary" aria-hidden />
          TSPUsim
        </a>
        <div className="hidden items-center gap-5 text-sm text-muted-foreground md:flex">
          {LINKS.map((l) => (
            <a
              key={l.label}
              href={l.href}
              className="transition-colors hover:text-foreground focus-visible:text-foreground"
            >
              {l.label}
            </a>
          ))}
        </div>
        <div className="ml-auto flex items-center gap-1">
          <Button variant="ghost" size="icon" asChild>
            <a href={REPO} aria-label="GitHub repository">
              <GithubIcon />
            </a>
          </Button>
          <Button variant="ghost" size="icon" onClick={() => setDark((d) => !d)} aria-label="Toggle dark mode">
            {dark ? <Sun /> : <Moon />}
          </Button>
        </div>
      </nav>
    </header>
  );
}
