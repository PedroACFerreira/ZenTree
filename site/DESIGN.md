# ZenTree Showcase Design System

`site/index.html` is a standalone, zero-dependency, offline-ready single HTML document presenting `ZenTree` (`ztree` / `zwt`) as the sister tool to `ZenGit` (`zgit`), `ZenGrep` (`zrg`), and `ZenFind` (`zf`).

## One-Job Sentence

On this screen, a developer or agent-platform engineer needs to see how much disk space and spin-up time `ZenTree` saves across parallel coding agents, test its zero-work-loss Attic recovery flow interactively, and copy the one-line install command.

## Palette & Surface Rules

- **Light surface (`Paper Light`):** `#F5F4EE` page canvas, `#ECEAE1` card surface, `#FAF9F5` interactive control surface, `#D8D5CA` 1px structural rules, `#141615` primary ink, `#565E66` secondary ink.
- **Dark surface (`Lab Dark`):** `#111214` page canvas, `#171A1E` card surface, `#1D2127` control surface, `#282D34` 1px structural rules, `#E6EDF3` primary ink, `#9198A1` secondary ink.
- **System preference & persistence:** Respects `prefers-color-scheme: dark` before first paint with zero flash of wrong theme, and persists explicit overrides in `localStorage` via the header toggle.
- **Single functional accent:** `#1E6B24` (Forest Green on Paper Light) and `#B8F23A` (Signal Lime on Lab Dark), used strictly for CoW shared extents, active controls, focus rings, and verified state indicators.

## Typography, Mobile Ergonomics, & Anti-Slop Hygiene

- **Display & UI copy:** `Adwaita Sans`, `Inter`, `system-ui`, `-apple-system`, `sans-serif` with `tabular-nums` on every metric (`>= 14px` body copy, `>= 12px` mono labels, max 5 type sizes).
- **Commands, paths, & receipts:** `JetBrains Mono`, `ui-monospace`, `SFMono-Regular`, `monospace`.
- **Measured phone thresholds:** Zero horizontal overflow from `320px` through `1440px`, `>= 44x44px` tap targets on controls, zero native `alert()`/`confirm()`, zero em-dashes, en-dashes, or decorative badges.
