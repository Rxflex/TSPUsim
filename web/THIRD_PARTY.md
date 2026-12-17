# Third-party code in the site

The site's own code is GPL-3.0-or-later, like the rest of TSPUsim. These
parts come from elsewhere, under their own licences, and keep them.

| Where | What | Licence |
|---|---|---|
| `src/components/ui/` except the Magic UI files below | [shadcn/ui](https://ui.shadcn.com) components, copied in by its CLI | MIT, © shadcn |
| `src/components/ui/terminal.tsx`, `hyper-text.tsx`, `number-ticker.tsx`, `flickering-grid.tsx`, `magic-card.tsx`, `animated-beam.tsx` | [Magic UI](https://magicui.design) components | MIT, © Magic UI |
| `src/index.css` theme variables | the `darkmatter` theme from [tweakcn](https://tweakcn.com) | Apache-2.0 |
| `src/components/site/github-icon.tsx` | GitHub mark, via [svgl](https://svgl.app) | GitHub's logo terms |

npm dependencies (React, Radix UI, motion, lucide, Tailwind CSS, fonts)
are listed in `package.json` with their own licences.

React Bits components were considered and left out: their licence (MIT
with the Commons Clause) forbids redistributing the components, which a
GPL repository does.
