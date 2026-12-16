---
name: airlock
description: Local dashboard for the airlock privacy proxy. A quiet near-black instrument panel where colour means state.
colors:
  bg: "#0a0c0f"
  panel: "#101318"
  raised: "#161a20"
  hover: "#1b2028"
  line: "#20262e"
  line-strong: "#2c333d"
  text: "#e7eaee"
  muted: "#a1aab5"
  faint: "#7d8793"
  accent: "#4c8dff"
  accent-fill: "#2563eb"
  accent-ink: "#ffffff"
  accent-soft: "rgb(76 141 255 / 0.14)"
  ok: "#3ccf74"
  ok-soft: "rgb(60 207 116 / 0.12)"
  warn: "#e2a93b"
  warn-soft: "rgb(226 169 59 / 0.13)"
  danger: "#ff5d55"
  danger-soft: "rgb(255 93 85 / 0.12)"
  light-bg: "#f6f7f9"
  light-panel: "#ffffff"
  light-raised: "#f9fafb"
  light-hover: "#f0f2f5"
  light-line: "#e3e6ea"
  light-line-strong: "#d2d7dd"
  light-text: "#12161b"
  light-muted: "#4d5763"
  light-faint: "#646e7a"
  light-accent: "#2563eb"
  light-accent-soft: "rgb(37 99 235 / 0.09)"
  light-ok: "#12773a"
  light-ok-soft: "rgb(18 119 58 / 0.1)"
  light-warn: "#8f5a00"
  light-warn-soft: "rgb(143 90 0 / 0.1)"
  light-danger: "#d1242f"
  light-danger-soft: "rgb(209 36 47 / 0.08)"
  ink-work: "#8b7cff"
  ink-personal: "#22c3b0"
  ink-3: "#f08a4b"
  ink-4: "#e05fae"
  ink-5: "#5fb3f0"
  ink-6: "#b5c64a"
typography:
  figure:
    fontFamily: "Geist, ui-sans-serif, system-ui, sans-serif"
    fontSize: "22px"
    fontWeight: 600
    letterSpacing: "-0.02em"
    fontFeature: "tnum"
  headline:
    fontFamily: "Geist, ui-sans-serif, system-ui, sans-serif"
    fontSize: "20px"
    fontWeight: 600
    letterSpacing: "-0.01em"
  state:
    fontFamily: "Geist, ui-sans-serif, system-ui, sans-serif"
    fontSize: "17px"
    fontWeight: 600
  title:
    fontFamily: "Geist, ui-sans-serif, system-ui, sans-serif"
    fontSize: "13px"
    fontWeight: 600
  body:
    fontFamily: "Geist, ui-sans-serif, system-ui, sans-serif"
    fontSize: "13px"
    fontWeight: 400
    fontFeature: "\"cv11\", \"ss01\""
  label:
    fontFamily: "Geist, ui-sans-serif, system-ui, sans-serif"
    fontSize: "12px"
    fontWeight: 400
  micro:
    fontFamily: "Geist, ui-sans-serif, system-ui, sans-serif"
    fontSize: "11px"
    fontWeight: 500
  mono:
    fontFamily: "Geist Mono, ui-monospace, Cascadia Code, Consolas, monospace"
    fontSize: "12px"
    fontWeight: 400
rounded:
  swatch: "2px"
  sm: "4px"
  md: "6px"
  lg: "8px"
  full: "9999px"
spacing:
  xs: "4px"
  sm: "8px"
  row: "10px"
  md: "12px"
  lg: "16px"
  xl: "24px"
  page: "32px"
components:
  button-primary:
    backgroundColor: "{colors.accent-fill}"
    textColor: "{colors.accent-ink}"
    rounded: "{rounded.md}"
    typography: "{typography.body}"
    height: "32px"
    padding: "0 12px"
  button-secondary:
    backgroundColor: "{colors.raised}"
    textColor: "{colors.text}"
    rounded: "{rounded.md}"
    height: "32px"
    padding: "0 12px"
  button-secondary-hover:
    backgroundColor: "{colors.hover}"
  button-ghost:
    backgroundColor: "transparent"
    textColor: "{colors.muted}"
    rounded: "{rounded.md}"
    height: "32px"
    padding: "0 12px"
  button-ghost-hover:
    backgroundColor: "{colors.hover}"
    textColor: "{colors.text}"
  button-danger:
    backgroundColor: "transparent"
    textColor: "{colors.danger}"
    rounded: "{rounded.md}"
    height: "32px"
    padding: "0 12px"
  button-danger-hover:
    backgroundColor: "{colors.danger-soft}"
  button-sm:
    height: "28px"
    padding: "0 10px"
    typography: "{typography.label}"
  input:
    backgroundColor: "{colors.panel}"
    textColor: "{colors.text}"
    rounded: "{rounded.md}"
    typography: "{typography.body}"
    height: "32px"
    padding: "0 10px"
  badge-idle:
    backgroundColor: "{colors.hover}"
    textColor: "{colors.muted}"
    rounded: "{rounded.sm}"
    typography: "{typography.micro}"
    height: "20px"
    padding: "0 6px"
  badge-ok:
    backgroundColor: "{colors.ok-soft}"
    textColor: "{colors.ok}"
    rounded: "{rounded.sm}"
    height: "20px"
  badge-warn:
    backgroundColor: "{colors.warn-soft}"
    textColor: "{colors.warn}"
    rounded: "{rounded.sm}"
    height: "20px"
  badge-danger:
    backgroundColor: "{colors.danger-soft}"
    textColor: "{colors.danger}"
    rounded: "{rounded.sm}"
    height: "20px"
  panel:
    backgroundColor: "{colors.panel}"
    rounded: "{rounded.lg}"
    padding: "16px"
  nav-item:
    textColor: "{colors.muted}"
    rounded: "{rounded.md}"
    height: "32px"
    padding: "0 10px"
  nav-item-active:
    backgroundColor: "{colors.hover}"
    textColor: "{colors.text}"
  placeholder-code:
    backgroundColor: "{colors.raised}"
    textColor: "{colors.muted}"
    rounded: "{rounded.sm}"
    typography: "{typography.mono}"
    padding: "2px 6px"
---

# Design System: airlock

## Overview

**Creative North Star: "The Instrument Panel"**

A standard developer dashboard in the Linear / Vercel / Railway register, tuned to sit open all day beside a dark terminal. Near-black layered surfaces, hairline borders, small dense type, and almost no colour. The one question it must answer at a glance is "am I protected right now?"; everything else is one click deeper.

Colour is a signal, not a finish. Green, amber and red mean ok, needs attention and failed/blocked. Identity inks (work violet, personal teal) mark whose context a row belongs to. Blue is the interactive voice: primary actions, links, focus and selection. Nothing else is tinted. Dark is the default; a full light scheme follows `prefers-color-scheme: light` and swaps every token in place.

Density is the point. Body copy is 13px on a 14px root, labels and metadata 12px, and rows are tight (10px vertical). The surface stays quiet until a crossing or a failure asks for attention.

**Key Characteristics:**
- Sidebar shell (232px) with sectioned bordered panels on a near-black ground.
- Tonal layering (bg, panel, raised, hover) and 1px lines carry depth; shadows are reserved for floating UI.
- Colour = state + identity ink + interactive blue. Never decoration.
- Mono for placeholders, paths, ports, model names and commands.
- Private values never appear; placeholders like `[[EMAIL_1]]`, types and counts do.

## Colors

A cool neutral ramp with three state hues, one interactive blue, and a small fixed set of identity inks. Every token is redefined for the light scheme (the `light-*` keys); components reference the role, never a scheme.

### Primary
- **Signal Blue** (`accent`): links ("All requests", "Change policy"), focus rings and outlines, input focus border, caret, selection tint, the logo mark, sent bars in the hourly chart, masked-by-type bars. Text and line use.
- **Action Blue** (`accent-fill`, #2563eb in both schemes): the solid fill of primary buttons and the on state of toggles, with white ink (`accent-ink`). Darker than Signal Blue so white text clears contrast.
- **Blue Wash** (`accent-soft`): selection background and the `row-new` arrival highlight.

### State (semantic, not decorative)
- **Running Green** (`ok` / `ok-soft`): proxy running, model loaded, policy line in its safe position, "Sent" badge, copy-confirmed check.
- **Caution Amber** (`warn` / `warn-soft`): degraded but not failed: local model off, a policy in its weaker position, "Not in effect yet" / pending-restart notes, settings row warnings.
- **Stop Red** (`danger` / `danger-soft`): stopped, unreachable, blocked, crossings, errors, the destructive Stop button, unacknowledged crossing count in the nav. Nonzero "Blocked" and "Crossings" figures turn red; zero stays neutral.

### Identity ink
- **Work Violet** (`ink-work`) and **Personal Teal** (`ink-personal`) are fixed. Other identity names hash into `ink-3`..`ink-6`. Ink appears only as an 8px square swatch with 2px corners beside the identity name, never as text colour or fill.

### Neutral
- **Ground** (`bg`): page and sidebar (sidebar at 95% with backdrop blur).
- **Panel** (`panel`): every section, table and input background.
- **Raised** (`raised`): secondary buttons, chips, code and placeholder pills, expanded table detail rows.
- **Hover** (`hover`): hover and active nav, idle badges, segmented selection, toggle off track, skeletons.
- **Hairline** (`line`) and **Strong Hairline** (`line-strong`): panel borders and row dividers; control borders and scrollbar thumb.
- **Text** (`text`), **Muted** (`muted`), **Faint** (`faint`): primary copy; secondary copy and descriptions; timestamps, table headers, placeholders, inactive icons.

### Named Rules
**The Colour Means Something Rule.** A hue may appear only if it reports state, marks an identity, or marks an interactive element. If removing the colour loses no information, remove it.

**The Zero Is Neutral Rule.** Counts take the danger tone only when nonzero. An empty crossings list is a calm message ("Work and personal have stayed apart."), not a green badge.

**The Two Blues Rule.** Signal Blue for lines, text and focus; Action Blue for filled controls with white ink. Do not put white text on Signal Blue.

## Typography

**Body Font:** Geist (via `next/font`, with ui-sans-serif, system-ui)
**Mono Font:** Geist Mono (with ui-monospace, Cascadia Code, Consolas)

**Character:** One neutral grotesk at small sizes with stylistic sets `cv11` and `ss01` on; mono for anything that is a literal string a machine would read.

### Hierarchy
- **Figure** (600, 22px, -0.02em, tabular): the 24h totals on Overview.
- **Headline** (600, 20px, -0.01em): page title in `PageHeader`, one per view.
- **State** (600, 17px): the status word in each services cell ("Running", "Loaded", "Off").
- **Title** (600, 13px): section and panel headings.
- **Body** (400/500, 13px): table cells, nav items, setting labels (500), buttons (500), inputs. Descriptions cap at 70ch, setting hints at 62ch.
- **Label** (400, 12px): descriptions, metadata, timestamps, table headers (500, faint), small buttons, hints, error notes.
- **Micro** (500, 11px): badges, nav count pill, chart axis ends.
- **Mono** (12px): placeholders, paths, ports, model names, endpoint, copyable commands, type names in counts.

### Named Rules
**The 11/12/13 Rule.** Running text uses only 11, 12 and 13px. Larger sizes exist only for the page headline (20), service state (17) and figures (22). New sizes need a reason that fits one of those roles.

**The Tabular Rule.** Every count, time and figure uses tabular numerals (`.tabular`).

## Layout

- **Shell:** at `md` (768px) and up, a two-column grid: sticky full-height 232px sidebar (logo, vertical nav, service status pinned to the bottom) and a main column with 32px side and top padding, content centred at max 1180px. Below `md`, the sidebar becomes a sticky top bar: logo, a right-aligned proxy status link ("Proxy running" / "Proxy stopped" / "Unknown" with its dot), and the nav as a horizontally scrolling strip with a right-edge fade mask; the active item scrolls into view. Main padding drops to 16px.
- **Rhythm:** 4px base. Page header has 24px bottom margin; sections stack with 16px gaps; panels pad 16px (headers 16px x 12px); list and table rows pad 10px vertically; settings rows 14px. Inline gaps 6 to 10px.
- **Overview:** services strip (3 cells, divided by hairlines, stacked below `md`), then the 24h band (figures 2x2 / 4-across at `sm` / 2x2 again beside the chart at `lg`), then a 7fr/5fr split: latest requests left, crossings and masked-by-type right. Grids collapse to one column below `lg`.
- **Tables:** dense, full-width inside a panel, horizontally scrollable with a 760px min width. Rows expand inline into a raised detail row (definition list, 120px label column at `sm`).
- **Save bar:** sticky 16px above the viewport bottom on settings pages, appearing only when there are unsaved changes, a pending restart or an error.

## Elevation & Depth

Flat by default. Depth comes from tonal steps (bg, then panel, then raised/hover) and 1px hairlines. Panels have no shadow. The only shadow is `shadow-pop`, used for the floating save bar; toggle knobs and the segmented selection carry a tiny utility shadow.

### Shadow Vocabulary
- **Pop** (`box-shadow: 0 8px 24px -12px rgb(0 0 0 / 0.6), 0 1px 2px rgb(0 0 0 / 0.4)`; light: `0 8px 24px -14px rgb(16 24 40 / 0.25), 0 1px 2px rgb(16 24 40 / 0.06)`): sticky save bar only.

### Named Rules
**The Hairline Not Shadow Rule.** Separate with a 1px `line` or a tonal step. A shadow means the element floats over content.

## Shapes

Small, consistent corners: 8px for panels and the save bar, 6px for buttons, inputs, nav items and copy lines, 4px for badges, chips, code pills and skeletons, 2px for identity swatches and chart bars, fully round for status dots, toggles, the nav count pill and meter bars. Borders are 1px throughout. The logo mark is a rounded rectangle with two door slots and a dot: two doors with a chamber between them.

## Components

### Buttons
Compact and quiet; one primary per context.
- **Shape:** gently rounded (6px), 1px border, 500 weight, 6px icon gap; `md` 32px tall / 13px, `sm` 28px / 12px.
- **Primary:** Action Blue fill, white ink, hover brightens 10%. Used for "Start proxy", "Save changes", "Restart proxy", "Load now".
- **Secondary (default):** raised fill, strong hairline border, hover to hover tone.
- **Ghost:** transparent, muted text; hover fills and brightens text ("Discard").
- **Danger:** transparent, red text, red 40% border, hover red wash ("Stop").
- **Busy:** label stays, a spinning loader replaces the icon, button disabled. **Disabled:** 50% opacity, not-allowed cursor.
- **Focus:** global 2px Signal Blue outline, 2px offset.

### Status dot
8px circle in a state tone. A running service adds a slow pulse ring (1.8s); reduced motion removes it. Always paired with a text state word, never alone.

### Badges
20px pill-cornered (4px) labels at 11px/500 on a soft wash of their tone: Sent (ok), Blocked (danger), model (idle). A blocked row shows the Blocked badge followed by the reason in muted text, with the `airlock…:` prefix stripped and the full text in the title.

### Panels (Section)
8px corners, `panel` fill, 1px `line` border, header row with 13px/600 title, optional 12px faint description and right-aligned actions (accent text links with an arrow), hairline under the header. Body pads 16px or runs flush for lists and tables.

### Inputs / Fields
- **Style:** 32px, `panel` fill, strong hairline, 6px corners, 13px text, faint placeholders, blue caret.
- **Hover:** border goes to faint. **Focus:** border to Signal Blue plus a 2px Signal Blue ring at 35%.
- **Select:** same base with room for the chevron. **Tag input:** wraps removable chips (raised, 4px, 12px, optional mono) and an inline field; Enter or comma adds, Backspace on empty removes; inline 12px red validation under it.
- **Toggle:** 36x20 track, Action Blue when on, hover-tone track with strong border when off, white 14px knob sliding on the expo ease. **Segmented:** panel-filled group; selected option on hover fill with text colour; arrow keys move and select.

### Navigation
32px items, 13px, 16px Lucide icons at 1.75 stroke. Inactive: muted text, faint icon, hover at 60% hover fill. Active: hover fill, 500 weight, text colour, `aria-current`. Crossings carries a red-wash count pill when unacknowledged crossings exist. Sidebar footer shows Proxy and Local model as dot + label + faint detail.

### Save bar (settings)
Floating panel with `shadow-pop`. Dirty: blue 50% border, "Unsaved changes", the file path it saves to and that the proxy applies it on its next restart, Discard (ghost) and Save changes (primary). Saved but not applied: strong-hairline border, "Not in effect yet." with either a Restart proxy primary (managed proxy) or the instruction to restart from its terminal (external proxy). Errors render as an error note inside. Leaving with unsaved changes triggers the browser's unload warning.

### Data display
- **Placeholder / Kbd pill:** mono 12px in a raised 4px pill with a hairline; placeholders in muted, commands in text.
- **Copy line:** mono command in a raised 6px box; copy icon flips to a green check for 1.4s.
- **Type counts:** mono type name (muted) + tabular count (text), top N then "+k" faint.
- **Hourly chart:** 24 bars, 3px gaps, 2px corners; sent in blue at 70% (full on hover), blocked in red stacked beneath; empty hours as a 2px hairline stub; native title per bar.
- **Empty states:** centred, optional faint icon, 13px/500 title, 12px muted explanation that says how to get data (often with a copy line).
- **Error note:** red 30% border, red wash, 12px red text, `role="alert"`.
- **Skeleton:** pulsing hover-tone blocks at the final content's size.
- **New row:** `row-new` fades from Blue Wash to transparent over 1.6s on the expo ease; the only authored motion besides the pulse ring.

## Do's and Don'ts

### Do:
- **Do** keep colour to state (ok / warn / danger), identity ink swatches, and interactive blue.
- **Do** show placeholders, types and counts; render placeholders, paths, ports, model names and commands in Geist Mono 12px.
- **Do** state what a control changes and when it applies ("Saves to {path}. The proxy applies it on its next restart.").
- **Do** pair every status dot with a word, and say "Unknown" / "can't reach" when status is unavailable instead of showing stale data as live.
- **Do** keep running text at 11/12/13px with tabular numerals for all numbers.
- **Do** use Action Blue (#2563eb) for filled controls with white ink and Signal Blue for links, focus and lines.
- **Do** keep proxy state visible at every width (sidebar footer on desktop, top bar below 768px).
- **Do** respect `prefers-reduced-motion`: all animation and transitions off.

### Don't:
- **Don't** put a raw private value on screen, in a title attribute, or in an error message.
- **Don't** tint panels, headers or icons for decoration, or use identity ink as text colour or fill.
- **Don't** add shadows to panels or cards; the save bar is the only floating surface.
- **Don't** paint a zero red or a calm empty state green.
- **Don't** add new running-text sizes or uppercase letter-spaced labels above sections.
- **Don't** show a primary action without saying its effect, or a saved setting without its pending-restart state.
