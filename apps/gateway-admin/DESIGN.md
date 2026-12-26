# Gateway admin design system

The admin panel is an operations console: people come here to answer three questions (is traffic
flowing, what needs attention, what changed) and to make careful changes. The design is compact,
calm and precise. Every element must carry information or an action.

All values below live in `src/app.css`. Components use semantic tokens (`bg-surface`, `text-muted`,
`border-line`, `bg-accent`), never raw colours, so both themes come from one place.

## Colour

| Token | Light | Dark | Use |
|---|---|---|---|
| `sidebar` | `#f6f7f9` | `#0d0e11` | Navigation column |
| `bg` | `#fbfbfc` | `#101114` | Page |
| `surface` | `#ffffff` | `#15171b` | Panels, tables, inputs |
| `raised` | `#ffffff` | `#1a1c21` | Menus, dialogs |
| `sunken` | `#f4f5f7` | `#0c0d10` | Wells, code, disabled controls |
| `hover` / `selected` | `#eff1f4` / `#e7eaf0` | `#1d2026` / `#232731` | Row and item states |
| `line` / `line-strong` | `#e3e5ea` / `#d2d6dd` | `#25282f` / `#333741` | Hairlines; control borders |
| `fg` / `muted` / `faint-ink` | `#111318` / `#565b66` / `#686e7a` | `#eceef2` / `#a0a6b1` / `#878d99` | Text levels |
| `accent` | `#2563eb` | `#2563eb` | Primary action, current item, focus, selection |
| `accent` text | `#1d4ed8` | `#7ba7ff` | Links and accent labels |
| `brand` | `#ff782b` | `#ff782b` | The logo only |
| `ok` / `warn` / `bad` / `busy` | ink `#15803d` / `#b45309` / `#c92a31` / `#0e7490` | `#4fd6a0` / `#efc47a` / `#ef646b` / `#3fc6e0` | Live state only |

Rules:

- **Blue is for interaction:** the primary button, the current navigation item, the selected tab,
  focus rings and checked controls. Orange appears only in the logo.
- **Status colours only mean live state:** healthy, degraded, failing, in progress. They are never
  decoration, and colour is never the only signal: every status has a word beside its dot.
- **One primary button per view.**
- **Contrast:** every text pair meets WCAG 2.2 AA (4.5:1). Measured:
  - `muted` on `surface`: 6.8 light, 7.3 dark.
  - `faint-ink` on `sidebar`: 4.8 light, 5.8 dark.
  - Status ink on its soft fill: 4.6 or more.
  - White on `accent`: 5.2 at rest, 6.7 on hover.
- **White-label override:** `--brand-custom` replaces the accent for installs that set their own
  brand colour.

## Type

The typeface is Geist, with Geist Mono for identifiers. Both are bundled, because the panel works offline.

| Role | Size / line height | Weight |
|---|---|---|
| Page title (`.h1`) | 20 / 28 | 600 |
| Section title (`.h2`) | 15 / 24 | 600 |
| Body, table cells | 13.5 / 20 | 400 |
| Labels, table headers, figure labels | 12.5–13 | 500 |
| Figures in a strip | 20 / 28, tabular | 600 |
| Identifiers (`.mono`) | 13 | 400 |

- Headers are sentence case, never uppercase with letter spacing.
- Numbers use tabular figures.
- Hierarchy comes from weight and colour before size.

## Space, size, radius

- **Spacing:** Tailwind's 4 px step (`--spacing: 0.25rem`).
- **Controls:**
  - Buttons and inputs: 32 px (`h-8`); `-sm` is 28 px and `-lg` is 40 px.
  - Checkboxes: 16 px.
  - Switches: 32×18 px.
- **Table rows:** 40 px; headers 36 px.
- **Sidebar:**
  - 240 px wide, or 56 px when collapsed with ⌘B.
  - Items are 32 px.
- **Header:** 48 px.
- **Radius:** chips 4 px, controls 6 px, panels, menus and dialogs 8 px. Nothing is rounder.
- **Icons:** Lucide at 16 px in navigation, buttons and rows, and 14 px in small buttons.
- **Elevation:** panels have a hairline border and, in light mode only, a 1 px shadow. Shadows are
  reserved for overlays such as menus and dialogs.

## Components (`src/components`, classes in `app.css`)

- **Buttons:** `.btn` (secondary), `.btn-primary`, `.btn-tertiary`, `.btn-ghost` and `.btn-destructive`.
  - Fills are flat: no gradients and no glow.
  - States: hover, active, focus-visible (accent ring), disabled, and `aria-busy`.
  - A button that waits for the answer to its own press is `aria-disabled`, not `disabled`:
    that would send the keyboard focus back to the top of the page. Its handler ignores a second press.
    One that is `disabled` all the same gets the focus back when it is on again (`lib/keepfocus.ts`).
- **Inputs:** `.input`, `.input-sm`, `.input-lg`, `select.input`, `.input-wrap` (leading icon),
  checkbox, radio, `.switch`, `.code` (CodeEditor), `Field`, `.label`, `.field-hint`, `.field-error`.
  - `aria-invalid` turns a field red.
  - Errors appear under the field, next to it.
- **Data tables:** `DataTable`, with search, sortable columns, a column menu, row selection,
  pagination and loading, empty and error rows.
  - The footer appears only when there is more than one page or a filter is active.
  - Row actions are quiet text buttons, and the destructive one stays red.
- **Figures:** `.statbar` is one framed strip whose cells are split by hairlines. It replaces rows
  of separate cards.
  - `MetricCard` is one cell.
  - `Sparkline` is a 96×28 line of recent values, labelled for screen readers.
- **Status:**
  - `StatusBadge` is a dot and a word on a soft fill.
  - `.pill` is the same without the component.
  - `.chip` is a neutral tag.
- **Tabs:** `Tabs` / `.tab`: an underline in the accent. `.seg` is a segmented switch for views and
  time windows.
- **Overlays:**
  - `Modal` (`<dialog>`): a title bar, a scrolling body, and a sticky action bar. With
    `.drawer` it opens as a side panel.
  - `confirmAction` and `ConfirmDelete` confirm destructive actions.
  - `.menu` and `.menu-item` are menus.
  - Toasts come from `lib/dialogs`.
  - `CommandPalette` opens with ⌘K or Ctrl K.
- **Page frame:**
  - `PageHeader`: title, one-line purpose, meta, actions; its breadcrumbs go to the top bar.
  - `PageState` and `EmptyState`: loading, empty, denied and error, each with a next step.
  - `ErrorBanner`: stale data or a partial failure, shown over data that stays visible.
  - `Skeleton` and `.skeleton`: placeholders while loading.
- **Focus:** a 2 px accent outline with a 2 px offset on every interactive element. Buttons and
  fields show a 3 px accent halo instead.

## Motion

- Transitions take 100–200 ms and change colour or opacity only.
- Dialogs fade in over 120 ms.
- `prefers-reduced-motion` turns every animation and transition off.

## Patterns

- **Live data:**
  - Refreshes are silent and keep focus, filters, search and open panels.
  - Polling pauses while the tab is hidden.
  - Traffic uses the server's event stream, with polling as the fallback.
- **Health:**
  - The states are healthy, unhealthy, failing and unchecked. Unchecked is not a failure.
  - Routes show their upstream's health.
  - Upstreams show each target's state beside its address.
- **Changes:**
  - Edits go to a draft.
  - The sticky bar shows the gateway's check.
  - One "Review and apply" dialog lists the changes by name, shows the line diff and takes a note.
  - Leaving with unapplied edits asks first.
  - History offers undo to the previous running version.
- **Do not use:** gradients, glass, glow, oversized headings, rows of equal giant metric cards,
  nested cards, decorative illustrations, emoji, or placeholder controls.
