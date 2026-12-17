import { useI18n } from "@/i18n";
import { REPO } from "@/lib/links";

export function Footer() {
  const { t } = useI18n();
  return (
    <footer className="border-t border-border/60">
      <div className="mx-auto flex max-w-7xl flex-col gap-2 px-4 py-8 text-sm text-muted-foreground sm:flex-row sm:items-center sm:justify-between sm:px-6">
        <p>{t.footer.note}</p>
        <a href={`${REPO}/issues/new/choose`} className="hover:text-foreground">
          {t.footer.report}
        </a>
      </div>
    </footer>
  );
}
