# Terminal UI: design and structure

How `ployrix-gateway manage` is built, for whoever changes it. What it does
for an operator is in [MANAGE.md](MANAGE.md).

## Principles

- Every change goes through the admin panel's API with the operator's own
  token or session, also on the gateway's own machine (`sudo … manage` uses
  the root socket, which the panel authorizes as the local owner). The
  terminal never reads or writes the gateway's files and never skips a check
  because it runs locally.
- Nothing is invented: a figure the API does not give is not drawn. An
  empty screen says why and what fills it.
- A change is previewed (the API's own plan or diff) and confirmed before it
  is applied, and applied against the version it was previewed on, so a
  change by another client is refused (409) instead of overwritten.
- What was typed is never lost to an error.
- State is never shown by colour alone: a word or a mark (`●`, `▲`, `✕`,
  `▸`, `›`) goes with it, so it reads in 16 colours, with `NO_COLOR` and for
  colour-blind operators.

## Structure

| Part | File | Role |
| --- | --- | --- |
| App state and loop | `crates/installer/src/manage.rs` | screens, rows, overlays, keys, mouse, drawing |
| Key table | `manage/keys.rs` | every key per screen; help, footer and the actions menu read it |
| Text editing | `manage/input.rs` | grapheme-aware cursor, words, cuts, horizontal scroll, masking, click to column |
| Server folders | `manage/picker.rs` | the folder picker over the panel's `/browse` |
| External editor | `manage/editor.rs` | `$EDITOR` on a private 0700 temp copy of the config |
| Tables | `manage/table.rs` | columns, widths, sorting, tones |
| Colours | `brand.rs` | palette, light theme, `NO_COLOR`, reduction to 256 and 16 colours |

The terminal thread owns the `App` and does only input and drawing. API
calls run on a current-thread Tokio runtime in a worker thread; jobs go to
it and results come back over bounded channels (`sync_channel(8)`), so a
slow panel never blocks a key and a burst of input never grows a queue.
Live traffic is read by its own thread into a mailbox that keeps only the
latest frame.

The loop draws only when something changed (an input, a result, a live
frame) and otherwise once a second for clocks and ages. All pending input is
handled before the next frame, so a paste or a held key costs one draw.
Space pauses a screen: no requests for it, live frames dropped.

### Overlays

At most one dialog takes input, in this order from the top: help, confirm,
viewer, folder picker, form, order editor, actions menu, command palette.
`App::layer()` names the one in front; keys and the mouse go only to it.

A form that is submitted is parked while its preview or answer is pending.
A refusal (a local check, an API 4xx, a 409) brings it back with the reason
inside it; `Esc` on the preview goes back to it; an applied change drops it.

### Mouse

Every frame clears and refills `Hits`: the sidebar entries, table rows and
headers, and the dialog's own targets (`Click::Key` for buttons,
`Click::Field` with the field's text column, `Click::Cycle` for `◂▸`,
`Click::Item` for list entries) together with the dialog's rectangle. A
click is matched against the frame the operator sees, so it stays right
after a resize. While a dialog is open, a click outside its rectangle does
nothing. Movement events are ignored; press, release, drag and the wheel
are told apart by crossterm. `M` turns the mouse off so the terminal can
select text, and it is off while text to copy is shown.

## Layout

```
 ● Ployrix Gateway  ● connected  gateway ● running  rev 12      https://…  ? keys · Ctrl-K commands
 ┌ sidebar ┐ ┌ main area ───────────────────────────────┐ ┌ details (≥ 151 cols) ┐
 │ logo    │ │ title · count                             │ │ every column of the  │
 │ 1 …     │ │ table / panels                            │ │ selected row, its    │
 │ 2 …     │ │                                           │ │ actions              │
 └─────────┘ └───────────────────────────────────────────┘ └──────────────────────┘
  filter · message (expires) · or the screen's keys
```

| Width | Sidebar |
| --- | --- |
| ≥ 110 | names with the logo (logo from 22 rows) |
| 76–109 | names, 18 columns, no logo |
| 56–75 | rail of keys and initials |
| < 56 | one line of screens on top |

Below 40×10 the screen shows only a note with the size it needs. Dialogs
are drawn between the header and the footer, so neither is covered; the
viewer takes the whole screen.

## Colour

The palette is the admin panel's (`brand.rs`), with a contrast of at least
4.5:1 for text on its ground in both themes (`PLOYRIX_GATEWAY_THEME=light`).
Each frame is drawn in 24-bit colour and then reduced to what the terminal
shows: `COLORTERM=truecolor` (or kitty, WezTerm, Alacritty) keeps it,
`TERM=*256*` maps each colour to the nearest of the xterm 256 palette (a
weighted distance, so the brand orange stays orange), anything else uses
the 16 basic colours, where the grounds become the terminal's own and the
selection is reversed. `PLOYRIX_GATEWAY_COLORS=truecolor|256|16` overrides
the guess; `NO_COLOR` removes colour and keeps bold, underline and reverse.

| Meaning | Mark | Colour |
| --- | --- | --- |
| healthy, connected, added | `●`, `+` | green |
| warning, stale, changed | `▲`, `old → new` | amber |
| failure, unreachable, removed | `✕`, `-` | red |
| focus | `›`, `▸`, reversed | brand |

## Text fields

A field entered from the keyboard (or whose choice just changed) has no
cursor of its own (`Form.cursor` is `None`): its whole value counts as
selected, so typing replaces it and a deletion clears it, as in any text
field; a move or a click gives it a cursor. `input.rs` keeps the text and a byte cursor that always sits on a grapheme
boundary, so a combining accent, a ZWJ emoji or a CJK character moves and
deletes as one. Drawing uses display width: a long value scrolls to keep the
cursor in view and marks hidden text with `‹` and `›`; a click maps a cell
back to a byte offset. Secrets are drawn as one `•` per grapheme, never
logged, kept in a `Zeroizing` string that reserves its capacity up front so
editing leaves no copies behind. Control characters (from a paste too) are
dropped.

## Permissions

At start the terminal reads `GET /api/v1/auth/me` once and keeps the
`permissions` it lists. `manage::needs` names what each palette command
asks of the API (`config_write`, `certificates`, `settings`, `read`),
taken from the checks in the panel's handlers; the palette greys and
sorts last what is missing and does not run it. When the answer has no
permissions (an older panel, an error) every command is offered. The API
remains the only authority: nothing is hidden from the keys on a screen,
and a refusal comes back as its 403.

## Terminal lifecycle

Raw mode, the alternate screen, mouse capture and bracketed paste are set
up and torn down by a guard, also on a panic and on SIGINT, SIGTERM and
SIGHUP; after a signal the program exits with 128 + the signal's number.
`$EDITOR` runs with the terminal restored and the screen is redrawn after.

## Tests

`cargo test -p ployrix-gateway-installer` covers the editing functions, the
key handling, the parking of forms, the confirmation, the palette, mouse
targets in dialogs, the sidebar focus, the pause, and that every screen
draws at every size from 40×10 to 200×60 without a cell left unpainted
(ratatui's `TestBackend`). Real terminal behaviour (escape sequences,
resize, signals, mouse reports) was checked by driving the binary in a PTY
against a local panel and gateway.
