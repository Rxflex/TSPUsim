import { MotionConfig } from "motion/react";
import { PlaygroundSection } from "@/components/playground";
import { Findings } from "@/components/site/findings";
import { Footer } from "@/components/site/footer";
import { Hero } from "@/components/site/hero";
import { Nav } from "@/components/site/nav";
import { TooltipProvider } from "@/components/ui/tooltip";

export default function App() {
  return (
    <MotionConfig reducedMotion="user">
      <TooltipProvider>
        <Nav />
        <main>
          <Hero />
          <Findings />
          <PlaygroundSection />
        </main>
        <Footer />
      </TooltipProvider>
    </MotionConfig>
  );
}
