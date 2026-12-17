import { Suspense, useEffect } from "react";
import { Navigate, Outlet, useParams } from "react-router";
import { Footer } from "@/components/site/footer";
import { Nav } from "@/components/site/nav";
import { isLang, LangProvider, preferredLang, rememberLang } from "@/i18n";

/** Every page sits under its language: #/en/..., #/ru/... */
export function Layout() {
  const { lang } = useParams();
  const valid = isLang(lang);

  useEffect(() => {
    if (valid) rememberLang(lang);
  }, [lang, valid]);

  if (!valid) return <Navigate to={`/${preferredLang()}`} replace />;
  return (
    <LangProvider lang={lang}>
      <Nav />
      <main className="min-h-[calc(100svh-8rem)]">
        <Suspense fallback={null}>
          <Outlet />
        </Suspense>
      </main>
      <Footer />
    </LangProvider>
  );
}
