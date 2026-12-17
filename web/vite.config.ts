import path from "node:path";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// Relative base: the site is served from /TSPUsim/ on GitHub Pages.
export default defineConfig({
  base: "./",
  // motion and Radix make one ~550 kB chunk; the page needs all of it.
  // The study pages are read from the repository, one level up.
  server: { fs: { allow: [".."] } },
  build: { chunkSizeWarningLimit: 700 },
  plugins: [react(), tailwindcss()],
  resolve: { alias: { "@": path.resolve(__dirname, "./src") } },
});
