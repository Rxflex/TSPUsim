import { MotionConfig } from "motion/react";
import { lazy } from "react";
import { HashRouter, Navigate, Route, Routes } from "react-router";
import { TooltipProvider } from "@/components/ui/tooltip";
import { preferredLang } from "@/i18n";
import { HomePage } from "@/pages/home";
import { Layout } from "@/pages/layout";

// The playground (WebAssembly glue) and the reader (Markdown) load on first visit.
const PlaygroundPage = lazy(() => import("@/pages/playground").then((m) => ({ default: m.PlaygroundPage })));
const ResearchPage = lazy(() => import("@/pages/research").then((m) => ({ default: m.ResearchPage })));

export default function App() {
  return (
    <MotionConfig reducedMotion="user">
      <TooltipProvider>
        <HashRouter>
          <Routes>
            <Route path="/" element={<Navigate to={`/${preferredLang()}`} replace />} />
            <Route path="/:lang" element={<Layout />}>
              <Route index element={<HomePage />} />
              <Route path="playground" element={<PlaygroundPage />} />
              <Route path="research/:page?" element={<ResearchPage />} />
              <Route path="probes" element={<ResearchPage fixed="probes" />} />
              <Route path="*" element={<Navigate to=".." replace />} />
            </Route>
          </Routes>
        </HashRouter>
      </TooltipProvider>
    </MotionConfig>
  );
}
