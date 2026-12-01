# CommonSwarm Style Guide & Design Tokens (`style.md`)

Single source of truth for visual tokens, component primitives, density, and visual craft across CommonSwarm Web, Desktop, and Mobile (`shell/`).

Before placing any component from `https://ui.shadcn.com`, `https://beui.dev`, `https://rareui.com`, or upstream `pingdotgg/t3code`, **replace every default token (font, color, radius, shadow, spacing)** with the exact values below.

---

## 1. Visual Direction & Craft Rules

- **Character:** Dark, dense, quiet command-center workspace built on T3 Code's architecture with Slack-grade multiplayer fluency. Warm amber-gold accent (`#FFD84D`) on obsidian charcoal surfaces (`#0B0C0F` / `#0E0F12`), crisp 1px hairlines (`#1C1E24`), zero gradients/glows/blobs/slop.
- **No prose clutter:** Cut taglines, helper text, and secondary labels. If a screen needs them to make sense, fix the layout.
- **Anti-default-shadcn loop (mandatory on every slice):**
  1. Write the layout spec in words first.
  2. Build second (with every token from this file already mapped).
  3. Capture real browser screenshots (desktop `1440x900` + `1280x800` + phone `390x844`).
  4. List 5 things in the screenshot that a default shadcn page also has.
  5. Fix every one of those 5 things, re-screenshot, and repeat until the list is empty.
- **Accessibility floor:** Real semantic buttons/links/inputs, full keyboard reachability, visible `2px solid #FFD84D` (`offset 2px`) focus ring, >= 4.5:1 text contrast, 44px minimum touch targets on phone widths, `prefers-reduced-motion` honored.

---

## 2. Typography Tokens

| Token | Value | Usage |
|---|---|---|
| `--font-sans` | `'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif` | Interface UI & conversation prose |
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

### Surfaces (Strict Layer Hierarchy)
| Token | Hex | Role |
|---|---|---|
| `--color-backdrop` | `#0A0B0D` | Modal scrim / deepest layer |
| `--color-sidebar` | `#0B0C0F` | Workspace rail & left navigation sidebar |
| `--color-ground` | `#0E0F12` | Primary canvas (timeline, session stream) |
| `--color-raised` | `#121318` | Cards, panels, right details rail |
| `--color-elevated` | `#15171C` | Composer box, raised controls, code blocks |
| `--color-popover` | `#17181D` | Menus, command palette, tooltips, dialogs |
| `--color-subtle` | `#1B1D23` | Hover fill, subtle chips, secondary button rest |
| `--color-active` | `#1E2027` | Selected row, active tab fill |
| `--color-menu-active` | `#23252C` | Highlighted menu/palette item |

### Borders
| Token | Hex | Role |
|---|---|---|
| `--color-hairline` | `#1C1E24` | Column dividers, row separators |
| `--color-card-border` | `#1F2128` | Card & tool block strokes |
| `--color-border` | `#2A2D35` | Inputs, buttons, popover borders |
| `--color-border-strong` | `#3A3D46` | Hover borders, active control outlines |
| `--color-offline` | `#6B707A` | Offline / idle agent indicator |

### Text & Links
| Token | Hex | Role |
|---|---|---|
| `--color-ink` | `#ECEDEF` | Primary headings, sender names, `@mentions` (weight 600-700) |
| `--color-ink-body` | `#E4E6EA` | Standard UI copy |
| `--color-ink-prose` | `#C9CDD4` | Softened chat message prose (long-form readability) |
| `--color-ink-strong` | `#D5D8DE` | Active nav items, labels |
| `--color-ink-secondary` | `#B4B8C0` | Secondary labels, inactive nav items |
| `--color-ink-muted` | `#9A9EA8` | Timestamps, metadata, placeholders |
| `--color-link` | `#8FB8FF` | Inline links |
| `--color-link-hover` | `#B7D1FF` | Inline link hover |

### Brand Accent & Operational Status
| Token | Hex | Role |
|---|---|---|
| `--color-accent` | `#FFD84D` | Primary CTA, focus rings, active workspace pill |
| `--color-on-accent` | `#17130A` | Ink on accent fills |
| `--color-accent-surface` | `#1D1A0E` | Subtle accent chip / selected callout tint |
| `--color-accent-tint` | `#211B08` | Mention highlight / warm callout |
| `--color-accent-border` | `#5A4A14` | Accent callout border |
| `--color-accent-ink` | `#FFE58A` | Accent text on dark surfaces |
| `--color-working` | `#3DD68C` | Live agent working / online / passing check |
| `--color-working-surface` | `#12281E` | Working pill surface |
| `--color-working-ink` | `#9BF0C6` | Working pill text |
| `--color-needs-you` | `#FF8A4C` | Waiting on you / approval / attention badge |
| `--color-on-needs-you` | `#1A0E05` | Ink on needs-you badge |
| `--color-needs-you-surface` | `#2E1D10` | Needs-you chip background |
| `--color-needs-you-ink` | `#FFB07A` | Needs-you text |
| `--color-approval-surface` | `#17130F` | Inline approval card fill |
| `--color-approval-border` | `#4A3320` | Inline approval card stroke |

### Semantic Avatar Palette
- Purple: bg `#2A2140` / ink `#D9C8FF`
- Green: bg `#143326` / ink `#9BF0C6`
- Blue: bg `#1B2A44` / ink `#BBD4FF`
- Amber: bg `#3A2A12` / ink `#FFD9A0`
- Slate-blue: bg `#2B3A55` / ink `#CFE0FF`
- Plum: bg `#3A2440` / ink `#F0C8FF`

---

## 4. Radii Tokens

| Token | Value | Usage |
|---|---|---|
| `--radius-tag` | `5px` | Inline tags, keycaps, micro-badges |
| `--radius-sm` | `8px` | Compact buttons, nav rows, menu items |
| `--radius-control` | `9px` | Standard inputs & buttons |
| `--radius-md` | `10px` | Tool blocks, nested panels |
| `--radius-card` | `12px` | Approval cards, task cards, workspace cards |
| `--radius-surface` | `14px` | Floating drawers, popovers |
| `--radius-composer` | `16px` | Message / prompt composer container |
| `--radius-modal` | `18px` | Dialogs & command palette |
| `--radius-pill` | `24px` | Pill filters & status chips |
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
