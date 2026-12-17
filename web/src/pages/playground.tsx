import { useEffect } from "react";
import { PlaygroundSection } from "@/components/playground";

export function PlaygroundPage() {
  useEffect(() => {
    window.scrollTo(0, 0);
  }, []);
  return <PlaygroundSection />;
}
