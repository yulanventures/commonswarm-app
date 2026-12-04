# CommonSwarm Style Guide & Design Tokens (`style.md`)

Single source of truth for visual tokens, component primitives, density, and visual craft across CommonSwarm Web, Desktop, and Mobile (`shell/`).

Before placing any component from `https://ui.shadcn.com`, `https://beui.dev`, `https://rareui.com`, or upstream `pingdotgg/t3code`, **replace every default token (font, color, radius, shadow, spacing)** with the exact values below.

---

## 1. Visual Direction & Craft Rules

- **Character:** Dark, dense, quiet command-center workspace built on T3 Code's architecture with Slack-grade multiplayer fluency, aligned to the Yulan Ventures v2 Alloy palette and x6sense soft-UI craft. Alloy bright lime (`#D6F25C`, ink `#151B0A`) for primary CTAs and focus rings and bright sky (`#8AB2FF`, ink `#10182A`) for deliberate secondary CTAs (capped to 2–5% of painted surface), paired with muted olive (`#80963A` / `#C3D985`), muted sky (`#8AA2D5`), and warm earth (`#CEBAA2` / `#E3D5C2`) on Alloy obsidian surfaces (`#0B0C0F` / `#111317` / `#14171C`) with crisp 1px hairlines (`#292C31`), zero gradients/glows/blobs/slop.
- **No prose clutter:** Cut taglines, helper text, and secondary labels. If a screen needs them to make sense, fix the layout.
- **Anti-default-shadcn loop (mandatory on every slice):**
  1. Write the layout spec in words first.
  2. Build second (with every token from this file already mapped).
  3. Capture real browser screenshots (desktop `1440x900` + `1280x800` + phone `390x844`).
  4. List 5 things in the screenshot that a default shadcn page also has.
  5. Fix every one of those 5 things, re-screenshot, and repeat until the list is empty.
- **Accessibility floor:** Real semantic buttons/links/inputs, full keyboard reachability, visible `2px solid #D6F25C` (`offset 2px`) focus ring, >= 4.5:1 text contrast, 44px minimum touch targets on phone widths, `prefers-reduced-motion` honored.

---

## 2. Typography Tokens

| Token | Value | Usage |
|---|---|---|
| `--font-sans` | `'Outfit', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif` | Interface UI & conversation prose |
| `--font-mono` | `'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, 'Liberation Mono', monospace` | Commands, file paths, diffs, terminal, code, IDs |
| `--text-2xs` | `10px / 1.3` | Compact micro-counters |
| `--text-badge` | `11px / 1.2` | Status badges, keycaps (`⌘K`), timestamps |
| `--text-xs` | `12px / 1.35` | Metadata, section headers, secondary captions |
| `--text-sm` | `13px / 1.45` | Sidebar rows, compact controls, dense tables |
| `--text-md` | `14px / 1.45` | Buttons, inputs, thread titles, tool rows |
| `--text-base` | `15px / 1.5` | Desktop message body & primary reading text |
| `--text-lg` | `16px / 1.45` | Phone base body & primary headers |
| `--text-phone-title` | `17px / 1.25` | Mobile top bar title |
| `--text-dialog-title` | `22px / 1.25` | Modal / dialog headings |
| `--tracking-tighter` | `-0.02em` | Headings & titles |
| `--tracking-tight` | `-0.01em` | Channel & thread names |
| `--tracking-normal` | `0em` | Body prose |
| `--tracking-label` | `0.04em` | Compact structural group markers only |

---

## 3. Color Tokens (Surfaces, Borders, Text, Semantic States)

### Surfaces (Strict Alloy Dark Layer Hierarchy)
| Token | Hex | Role |
|---|---|---|
| `--color-backdrop` | `#08090C` | Modal scrim / deepest layer |
| `--color-sidebar` | `#0B0C0F` | Workspace rail & left navigation sidebar (Alloy `--bg`) |
| `--color-ground` | `#0B0C0F` | Primary canvas (timeline, session stream; Alloy `--bg`) |
| `--color-raised` | `#111317` | Cards, panels, right details rail (Alloy `--panel`) |
| `--color-elevated` | `#14171C` | Composer box, raised controls, code blocks (Alloy raised) |
| `--color-popover` | `#14171C` | Menus, command palette, tooltips, dialogs (Alloy raised) |
| `--color-subtle` | `#1C2027` | Hover fill, subtle chips, quiet secondary button rest |
| `--color-active` | `#252932` | Selected row, active tab fill (Alloy off-black) |
| `--color-menu-active` | `#292C31` | Highlighted menu/palette item (Alloy `--line`) |

### Borders
| Token | Hex | Role |
|---|---|---|
| `--color-hairline` | `#22252A` | Column dividers, row separators |
| `--color-card-border` | `#292C31` | Card & tool block strokes (Alloy `--line`) |
| `--color-border` | `#343944` | Inputs, buttons, popover borders |
| `--color-border-strong` | `#555C67` | Hover borders, active control outlines |
| `--color-offline` | `#777E88` | Offline / idle agent indicator |

### Text & Links
| Token | Hex | Role |
|---|---|---|
| `--color-ink` | `#F0F0ED` | Primary headings, sender names, `@mentions` (Alloy `--text`, weight 600-700) |
| `--color-ink-body` | `#E6E8EC` | Standard UI copy |
| `--color-ink-prose` | `#C5CCD6` | Softened chat message prose (long-form readability) |
| `--color-ink-strong` | `#DFE3E9` | Active nav items, labels |
| `--color-ink-secondary` | `#B4BAC4` | Secondary labels, inactive nav items |
| `--color-ink-muted` | `#969BA5` | Timestamps, metadata, placeholders (Alloy `--muted`) |
| `--color-link` | `#8AA2D5` | Inline links (Alloy muted sky) |
| `--color-link-hover` | `#9EC4FF` | Inline link hover (bright sky hover) |

### Brand Accents & Operational Status
| Token | Hex | Role |
|---|---|---|
| `--color-accent` | `#D6F25C` | Primary CTA, focus rings, active workspace rail marker (Alloy `--acid`) |
| `--color-accent-hover` | `#E5FF80` | Primary CTA hover |
| `--color-accent-pressed` | `#C5E239` | Primary CTA pressed |
| `--color-on-accent` | `#151B0A` | Ink on bright lime accent fills (14.01:1 AAA) |
| `--color-accent-surface` | `#19200C` | Subtle muted lime chip / selected callout tint |
| `--color-accent-tint` | `#212B10` | Mention highlight / active callout |
| `--color-accent-border` | `#53641A` | Accent callout & unread divider stroke |
| `--color-accent-ink` | `#C3D985` | Muted lime accent text on dark surfaces |
| `--color-sky` | `#8AB2FF` | Deliberate bright sky secondary CTA |
| `--color-sky-hover` | `#9EC4FF` | Secondary sky CTA hover |
| `--color-sky-pressed` | `#78A0FA` | Secondary sky CTA pressed |
| `--color-on-sky` | `#10182A` | Ink on bright sky fills (8.34:1 AAA) |
| `--color-sky-surface` | `#121B2E` | Subtle muted sky chip fill |
| `--color-sky-border` | `#3D517F` | Muted sky callout border |
| `--color-sky-ink` | `#8AA2D5` | Muted sky text on dark surfaces |
| `--color-working` | `#80963A` | Live agent working / online / passing check (Yulan olive) |
| `--color-working-surface` | `#161E0D` | Working pill surface |
| `--color-working-ink` | `#C3D985` | Working pill text (muted lime) |
| `--color-needs-you` | `#CEBAA2` | Waiting on you / approval / attention badge (Yulan warm earth) |
| `--color-on-needs-you` | `#160D06` | Ink on needs-you badge (10.21:1 AAA) |
| `--color-needs-you-surface` | `#24170D` | Needs-you chip background (Yulan espresso) |
| `--color-needs-you-ink` | `#E3D5C2` | Needs-you text (Yulan tan) |
| `--color-approval-surface` | `#17120E` | Inline approval card fill |
| `--color-approval-border` | `#503B28` | Inline approval card stroke (Yulan walnut) |
| `--color-danger` | `#D9483F` | Destructive action border / invalid input / error indicator |
| `--color-danger-surface` | `#2A1214` | Destructive button & error callout fill |
| `--color-danger-border` | `#6B2321` | Destructive button & error callout stroke |
| `--color-danger-ink` | `#F5A6A0` | Destructive button & error text on dark surfaces |

### Semantic Avatar Palette
- Purple: bg `#242138` / ink `#C8C2E6`
- Green: bg `#1D2812` / ink `#C3D985`
- Blue: bg `#18243A` / ink `#C6D8FA`
- Amber: bg `#2C2014` / ink `#E3D5C2`
- Slate-blue: bg `#252932` / ink `#DFE3E9`
- Plum: bg `#2E1F2A` / ink `#E3C2D6`

---

## 4. Radii Tokens

| Token | Value | Usage |
|---|---|---|
| `--radius-tag` | `6px` | Inline tags, keycaps, micro-badges |
| `--radius-sm` | `8px` | Compact icon buttons, nav rows, menu items |
| `--radius-control` | `10px` | Standard inputs & compact controls |
| `--radius-md` | `12px` | Tool blocks, nested panels |
| `--radius-card` | `14px` | Approval cards, task cards, workspace cards |
| `--radius-surface` | `16px` | Floating drawers, popovers |
| `--radius-composer` | `18px` | Message / prompt composer container |
| `--radius-modal` | `20px` | Dialogs & command palette |
| `--radius-pill` | `999px` | Pill buttons, filters & status chips |
| `--radius-full` | `9999px` | Avatars, presence dots |

---

## 5. Shadows & Motion Tokens

| Token | Value | Usage |
|---|---|---|
| `--shadow-modal` | `0 30px 80px rgba(0, 0, 0, 0.6)` | Dialogs, command palette |
| `--shadow-popover` | `0 12px 32px rgba(0, 0, 0, 0.45)` | Dropdown menus, popovers, slash menus |
| `--backdrop-opacity` | `0.82` | Modal backdrop over `#0A0B0D` |
| `--ease-quiet` | `cubic-bezier(0.2, 0, 0, 1)` | All micro-transitions |
| `--duration-fast` | `120ms` | Hover, menu open, selection transitions |
| `--duration-dialog` | `160ms` | Dialog / drawer entrance |

---

## 6. Spacing & Layout Geometry Tokens

| Token | Value | Role |
|---|---|---|
| `--spacing` | `4px` | Base grid unit |
| `--spacing-rail` | `56px` | Workspace rail width |
| `--spacing-nav` | `280px` | Primary navigation sidebar width |
| `--spacing-sidebar` | `336px` | Combined left rail + nav width |
| `--spacing-details` | `300px` | Right thread / inspector / details panel |
| `--spacing-header` | `56px` | Top conversation/session header height |
| `--spacing-phone-nav` | `78px` | Mobile bottom navigation bar height |
| `--spacing-dialog` | `680px` | Standard modal max width |
| `--spacing-message-max` | `640px` | Readable message / prose measure |
| `--spacing-waiting-max` | `860px` | Waiting-on-you queue max width |
| `--spacing-touch` | `44px` | Minimum mobile touch target |
| `--spacing-row-sm / md / lg / xl` | `30px / 32px / 36px / 44px` | Dense sidebar rows to touch rows |
| `--spacing-btn-xs / sm / md / lg` | `28px / 32px / 36px / 42px` | Button height scale |
| `--spacing-input` | `42px` | Standard text input height |
| `--spacing-pad-header` | `24px` | Horizontal header inset |
| `--spacing-pad-card-x / y` | `18px / 16px` | Card internal padding |
| `--spacing-pad-panel` | `20px` | Right-rail / drawer padding |
| `--spacing-pad-dialog-x / y` | `30px / 28px` | Modal internal padding |
| `--scrollbar-size` | `6px` | Subtle dark scrollbars (`#2A2D35` thumb) |

---

## 7. Required Component Library Sources & Mapping

Fetch clean primitive source code from:
- `https://ui.shadcn.com` (accessible Radix/Base primitives: `button`, `input`, `card`, `nav`, `dialog`, plus command/popover/tabs/tooltip/scroll-area/sheet where needed)
- `https://beui.dev` (refined high-density interaction patterns & surfaces)
- `https://rareui.com` (elevated micro-interactions & structural polish)

And preserve **T3 Code (`pingdotgg/t3code`)**'s real working UI systems wherever they already shine (layout shell, resizable panes, thread/session timeline, rich markdown/code/diff/terminal views, command palette, keyboard shortcuts, composer ergonomics, theme/store architecture), layering CommonSwarm's exact `style.md` tokens and multiplayer/Slack/cloud-native capabilities cleanly on top so upstream `pingdotgg/t3code` merges stay low-friction.
