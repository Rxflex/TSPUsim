import { REPO } from "@/lib/links";

export function Footer() {
  return (
    <footer className="border-t border-border/60">
      <div className="mx-auto flex max-w-7xl flex-col gap-2 px-4 py-8 text-sm text-muted-foreground sm:flex-row sm:items-center sm:justify-between sm:px-6">
        <p>GPL-3.0-or-later · a research model, not the real device · every rule cites its source</p>
        <a href={`${REPO}/issues/new/choose`} className="hover:text-foreground">
          Report what your line does →
        </a>
      </div>
    </footer>
  );
}
