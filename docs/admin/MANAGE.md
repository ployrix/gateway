# Terminal management center

`ployrix-gateway manage` opens a full-screen terminal interface for a running
gateway. It is the same management API as the web panel, reached with an API
token, so every read and change goes through the panel's authorization,
validation, guards and audit log. The proxy binary only hands the command to
`ployrix-gateway-installer manage` installed next to it; it carries none of
this code.

```bash
export PLOYRIX_GATEWAY_TOKEN_FILE=~/.config/ployrix/gateway.token   # mode 600
ployrix-gateway manage                                              # http://127.0.0.1:9443
ployrix-gateway manage --url https://gw-admin.example.com --ca-file ca.pem
```

On the server itself nothing needs setting up, in panel mode and in
terminal mode alike (INSTALLER.md, "Modes"): `sudo ployrix-gateway manage`
connects to root's socket, `/run/ployrix-gateway-admin/root.sock`, with no
token; the panel admits the connection because the kernel reports the peer
is root, and acts as the terminal-management account. The socket is used
only when no `--url`, `--token-file`, `$PLOYRIX_GATEWAY_URL`,
`$PLOYRIX_GATEWAY_TOKEN` or `$PLOYRIX_GATEWAY_TOKEN_FILE` is given. Without
sudo the socket refuses the connection, and so it does for the panel's own
service account.

A token is for managing from elsewhere (another machine, or the panel's
address through an SSH tunnel): create it in the panel under Users and access → API tokens. Give it only the
scopes you need: `read` shows the screens, `config_write` allows route edits
and rollbacks, `audit`, `users` and `settings` add those sections, `requests` lets `traffic requests` show visitors' requests. A token
changes in the configuration what its scopes allow, whoever made it: the
changes kept to owners (host paths, targets on this machine, certificate
files, listener trust, cluster peers, where the panel is reached) need an owner's token that also
carries `settings`; without it they are refused like an Operator's, and
the paths of secret files read `(redacted)`. A section
the token may not read says so instead of hiding the screen. The token is
read from `--token-file`, `$PLOYRIX_GATEWAY_TOKEN_FILE` or
`$PLOYRIX_GATEWAY_TOKEN`, never from arguments; token files follow the rules
in [INSTALLER.md](INSTALLER.md) (mode 600 or 400, at most 4 KiB). Plain HTTP
is refused unless the panel address is loopback.

## Screens

| Key | Screen | API (same as the panel) | Refresh |
|---|---|---|---|
| 1 | Overview | `GET /gateway/status` | 3 s |
| 2 | Routes: list, new, edit, delete | `GET /config`; `POST /config/validate`; `PUT /config` with `base` | 30 s |
| 3 | Upstreams: targets, health, answers by class | `GET /gateway/status` | 5 s |
| 4 | Certificates served now: source (file or ACME), state, days left, hosts, issuer, problem; import, renew | `GET /certificates`; `POST /certificates/import`; `POST /certificates/{name}/renew` | 15 s |
| 5 | Middleware per route, WAF mode, middleware sets; apply or delete a set | `GET /config`, `GET /middleware-sets`; `POST /middleware-sets/{name}/plan`; `DELETE /middleware-sets/{name}` | 30 s |
| 6 | Security: panel posture, WAF state, audit log | `GET /security/posture`, `GET /waf`, `GET /audit` | 15 s |
| 7 | Cache: statistics; purge | `GET /cache/stats`; `POST /cache/purge` | 15 s |
| 8 | History, rollback | `GET /config/versions`; `POST /config/versions/{id}/rollback` with `base` | 30 s |
| 9 | Diagnostics (Doctor): findings; fix one after a preview | `POST /doctor/run`; `POST /doctor/preview`, `POST /doctor/apply` | when shown and on `r` only |
| 0 | Settings: panel, modules, users, tokens | `GET /system`, `/modules`, `/users`, `/tokens` | 60 s |
| (Tab) | Containers the gateway's Docker provider sees | `GET /containers` | 5 s |
| (Tab) | Traffic: requests and 5xx per second per route, p50/p95, totals; the mode in the title (LIVE, POLLING, STALE) | `GET /traffic/stream` while shown; `GET /traffic/routes` when the stream fails | live (2 s); 5 s when polling |
| (Tab) | Topology: listener → host → route → middlewares → upstream → targets with health | `GET /config`, `GET /gateway/status` | 10 s |
| (Tab) | Nodes: each further gateway node (kind, address, reachable, in sync, revision, certificate days left for remote nodes, last error and warnings) and pending invites (name, address, expiry; never the code); sync | `GET /nodes`; `POST /nodes/sync` | 15 s |
| (Tab) | Sites: static sites, their releases, the routes serving each, upload limits; serve a release on a route | `GET /sites`, `GET /config`; `POST /config/validate`; `PUT /config` with `base` | 30 s |
| (Tab) | Inspector: which route each listener gives a request (host, path, method), what it does and the routes that lost | `POST /inspect` | when asked only |

Overview charts upstream responses per second and 5xx per second over the
last three minutes while it is open (or while Upstreams is), worked out from
the gateway's response counters between two readings.

`Z` undoes the last change from any screen: it shows what rolling back to the
previous applied version would change and applies it only after `y`, the
same as `R` on the History screen.

The sidebar marks a screen with a problem while you are on another one:
`Upstreams ●1` in red when a target is down, amber when something needs a
look soon (a certificate close to expiry, an expired node invite). Upstreams,
Certificates and Nodes are read in the background for this, one request at a
time; Diagnostics shows its badge after Doctor has run. On the narrow rail
the badge is a dot.

Tables size each column to what it holds and cut a value that does not
fit with `…` (dates are never cut); the selected row stays in view on long
lists. Status words are coloured: green healthy/`ok`/`yes`, amber warning,
unknown or expiring, red `DOWN`, critical, expired, `no` and any non-zero
5xx count; passed Doctor checks are dimmed and listed after the findings
that need attention. Times are UTC dates (`YYYY-MM-DD HH:MM`). The
colours are the admin panel's. A header line names the panel's address,
whether it answers (`● connected`, `▲ stale N s`, `✕ unreachable`), the
gateway's state and revision, and `⏸ PAUSED` while refreshing is paused;
every state is a word as well as a colour. The logo heads the sidebar on
terminals of at least 22 rows and 110 columns; from 76 to 110 columns the
sidebar lists the screens by name without it, from 56 to 76 it narrows to
a rail of keys and initials (the main area's title names the screen), and
below 56 the screens are one line at the top. From 151 columns a details
panel beside the table shows every column of the selected row and the
screen's actions. Below 40×10 the screen says it is too small instead of
drawing a cut-off layout, and only `q` and `Ctrl-C` work, which both quit. The sidebar has its own ground with white entries; the
selected screen is a brand-orange row. Tables have a header row on its own
ground, every other row striped, numbers aligned on the right, and an
orange mark beside the selected row. The screens paint the panel's
dark ground themselves, so they read the same on light and dark terminal
themes; every text colour meets WCAG AA (4.5:1) on it.
`PLOYRIX_GATEWAY_THEME=light` draws on a light ground instead, with colours
that meet the same ratio. With `NO_COLOR` set the screens use no colour at all
and show the selection reversed, failures bold and warnings underlined; only
a QR code stays black on white.
Colours follow what the terminal shows: 24-bit with `COLORTERM=truecolor`
(or a terminal known for it: kitty, WezTerm, Alacritty), the 256-colour
palette for `TERM=*-256color` without it (macOS Terminal, most SSH
sessions and tmux), and the 16 basic colours otherwise, where the grounds
are the terminal's own and the selection is reversed.
`PLOYRIX_GATEWAY_COLORS=truecolor|256|16` overrides the guess.

Only the screen in front is refreshed, with one request in flight at a time
(the Traffic screen's stream is open only while that screen is in front).
When a refresh fails, the last good data stays on screen, marked
`STALE, last updated N s ago`, and the error is shown in the status line.

## Keys

`?` (or `F1`) shows every key of the screen in front and the keys that work
everywhere. On a short terminal the list scrolls (`↑↓`, `PgUp`/`PgDn`,
`Home`/`End`, the wheel; the title says which lines are shown); any other
key or a click closes it. The footer lists the screen's most
used keys that fit, from the same table (`crates/installer/src/manage/keys.rs`);
a message there gives way to them again after a few seconds.

`←→` or `1`–`0` switch screens, and a screen you come back to keeps its
selected row. `Tab` moves the keys to the sidebar (its entry is marked `›`):
there `↑↓` pick a screen and `Enter`, `→`, `Esc` or `Tab` come back. `↑↓` (or
`j`/`k`) select, `PgUp`/`PgDn` move a page, `Home`/`End` (or `g`/`G`) go to
the first or last row. `Enter` acts on the selected row where a screen has
one obvious action (edit the route or upstream, fix the Doctor finding,
route a domain to the container, serve the site release); elsewhere it
opens the whole row as text to read and copy (an audit entry, a version, a
certificate). `.` opens the screen's actions as a menu. `/` filters rows,
`Ctrl-K`, `:` or `Ctrl-P` opens the command palette, `r` refreshes, `Space`
pauses refreshing the screen in front (live readings too) and resumes it,
`q` or `Ctrl-C` quits. An empty screen says what to press to fill it.

The command palette matches what is typed as a fuzzy search ("dmn" finds
"Add a domain"), best match first, with the key that runs each command on
its screen; `↑↓` select, `Enter` runs, `Ctrl-U` clears the search, `Esc`
closes. Commands that change the configuration open the same previews and
confirmations as their keys. The palette asks the panel what the
credential in use may do (a token's scopes, a signed-in account's role,
the terminal account on root's socket): a command it may not run is
listed after the others, greyed, with the permission it needs in place of
its key (`needs config_write`), and `Enter` on it only says so. This is a
guide: the API checks every request, and a key pressed on a screen is
still sent and answered by it.

Tables sort: `>`/`<` pick the next or previous column (left of the first
is the screen's own order), `S` flips the direction, and a click on a
header sorts by that column. Numbers sort as numbers, and ▲ or ▼ marks the
sorted column.

The mouse works everywhere a key does: a click picks a screen in the
sidebar or a row, a second click on the selected row acts like `Enter`, a
right click on a row selects it and opens its actions, the wheel moves the
selection. In dialogs a click focuses a form field and puts the cursor
where it lands, a click on `◂`/`▸` (or on the value of a choice field in
focus) changes the choice, and the buttons (`Preview`, `Apply`, `Cancel`,
`Choose`) are pressed with a click; the wheel moves between fields, entries
or preview lines, and scrolls the window of the middleware order. While a dialog is open only it gets the mouse: a click
beside it does nothing. Where the terminal reports where a click lands is
read from the frame just drawn, so it stays right after a resize. While
the mouse is read the terminal cannot select text, so `M` turns it off and
on, and it is off on its own while text meant to be copied (labels, an
invite code, a row) is shown.
An action chosen in the palette goes to the screen it works on: "Add a
domain" opens its form there, one for a selected row says which key to
press. On a gateway without routes the overview offers `a`, too.
Routes: `n` new, `a` add a domain (its name, where the application runs and
HTTPS come first; or an upstream that is there already, or a redirect to a
URL: every name of the domain, `www` and the apex
included, then answers one redirect to that URL in a single hop, while the
domain engine still lays out the listeners and the certificate), `p` set the selected route up for an
application, `e` edit, `o` order its middlewares (see
[MIDDLEWARE_ORDER.md](MIDDLEWARE_ORDER.md)), `d` delete. Certificates: `i`
imports a PEM pair, `n` renews the selected ACME certificate now (after a
confirmation). History: `R` rolls back to the selected version. Cache: `p`
purges (tenant, optional host, then URLs, tags or everything; soft keeps
serving while pages refresh), after a confirmation. Middleware: `a` applies
a set to routes (prefilled with the selected route) after the server's plan
is previewed, `x` deletes a set after a confirmation. Diagnostics: `f` asks
Doctor for the selected finding's fix and shows each edit (field, before,
after); `y` applies it as a new version with the preview's digest, so a
gateway that changed in between refuses it. Findings without an automatic
fix say what to do by hand. Nodes: `s` syncs drifted nodes after a
confirmation that lists them, `i` invites a node, `x` removes the selected
node or withdraws the selected invite (after a confirmation). Sites: `s`
serves the selected release on a route (prefilled with the route already
serving the site): the changed document is validated and its differences
previewed, and only `y` applies it; `c` creates a site, `u` uploads a
release, `x` deletes the selected release (or a site without releases).
Upstreams: `n` new, `e` edit, `d` delete, `c` canary rollout. Containers:
`a` routes a domain to the selected container, `l` builds its labels.
Topology: `↑↓` scroll, `/` keeps the lines that name a host, route,
upstream or target.
Routes and Middleware: `m` adds, changes or removes one middleware. `E`
opens the selected route, upstream or route middlewares (the whole
configuration on other screens) in `$EDITOR`. Inspector: `i` (or `Enter`)
asks a question, `r` asks it again. Screens after the tenth have no digit:
reach them with `Tab` or the palette.

In forms, `Tab`/`↑↓` move between fields. A field entered that way has its
value selected (drawn reversed and underlined): typing or a paste replaces
it, `Backspace` or `Delete` clears it, and `←`/`Home` or `→`/`End` keep it
and put the cursor at its start or end; a click puts the cursor where it
lands. In a text field `←→` move the
cursor (by word with `Ctrl` or `Alt`), `Home`/`End` (or `Ctrl-A`/`Ctrl-E`)
go to either end, `Backspace`/`Delete` remove a character either side,
`Ctrl-W` (or `Alt-Backspace`) the word before, `Ctrl-U` everything before
the cursor and `Ctrl-K` everything after; a paste goes in at the cursor
(line breaks left out), whole or not at all: a field takes 65,536 characters. The cursor moves by whole characters as they are
drawn (accents, emoji and CJK take the cells they show in), and a long
value scrolls sideways (`‹`/`›` mark hidden text). Fields with choices
(marked `◂▸`) cycle with `←→` and `Space` flips yes/no; typing a value
works too. `Ctrl-O` opens the folder picker on fields that take a server
folder, `Enter` previews, `Esc` cancels. Long forms scroll with the
cursor. Secrets are typed into a masked field (one `•` per character)
and never shown or logged.

What was typed is never lost: when `Enter` is refused, by a check of the
form or by the API (an invalid value, a refused plan, a 409 because
another client changed the configuration), the form comes back as it was
typed with the reason in red inside it. `Esc` on a preview opened from a
form, or `Enter` on its `Cancel`, goes back to that form to change it; `n`
drops the change. The same goes for a text from `$EDITOR` and for a changed
middleware order.

## Changing the configuration

Configuration kept in Git and applied from CI: see [GITOPS.md](GITOPS.md)
(`config validate|diff|apply|export|history|rollback`, exit statuses, an
example pipeline).

Every change is previewed before it is applied: added values in green
(`+`), removed ones in red (`-`), changed ones in amber as `old → new`;
secrets are shown redacted. The panel's warnings about the new configuration
stand with them. Arrows, `PgUp`/`PgDn`, `Home`/`End` and the
wheel scroll a long preview. `y` (or the `Apply` button) applies it; `Esc`
or `n` (or `Cancel`) does not. `Tab` or `←→` move between the two buttons,
`Enter` presses the one marked `▸`, which is `Cancel` when the dialog
opens. Other keys do nothing, so a stray key neither applies nor drops a
change. A `y` within a second after another letter is not taken, one answer
is for one question, and the panel's answer waits while something else is
in front.

A route form edits a copy of the configuration fetched with its version. It
shows ID, hosts, path prefix, upstream, tenant and listeners; everything
else in the route (middlewares, WAF policy, header and method matches, path
rewrite) is kept. `Enter` sends the changed document to
`POST /config/validate`; an invalid document is reported and nothing is
offered to apply. A valid one opens a preview of the differences (secrets
redacted, as in the panel). Only `y` applies it, with `PUT /config` and the
version the form started from as `base`: if anyone applied another version
meanwhile, the API answers 409 and nothing changes; refresh and edit again.
Rollbacks work the same way. Every change is a new configuration version
with a note such as `terminal: edit route shop`, listed in History and the
audit log.

Some changes the server plans itself: an application's setup, a middleware
set, an import, a rollout, an imported certificate. Where the account may
not apply such a plan, the answer says why in `refused` (null otherwise), so
that it can be shown to somebody who may.

## Certificates

`i` asks for a name, the absolute paths of the certificate and key files
(read by the terminal, at most 64 KiB each), optional hosts (a subset of
the certificate's names) and whether it is the default. The pair goes to
`POST /certificates/import`: the gateway checks that the key matches and the
certificate is valid now, keeps both owner-only under its state directory
in a new folder, and the API answers a plan adding (or repointing) the
`certificates` entry. The preview shows the gateway's notes (self-signed,
expiring soon) and the differences; `y` applies it with `base` as above.
`n` on an ACME row sends `POST /certificates/<name>/renew`; the state
updates on the next refresh. Both need the `certificates` scope.

Imported keys never outlive their use:

- The gateway checks the pair (parsing, key match, validity, the requested
  hosts) before it writes anything; a refused import writes nothing.
- A checked pair is written into a staging folder (`.staging-*`, owner-only,
  fsynced) and published by one rename to `certificates/<name>/<stamp>/`; a
  failed write removes the staging folder, and a gateway that restarts after
  a crash removes any staging folder left behind.
- If the panel cannot use a pair the gateway stored (its plan fails, the
  audit cannot be written), it removes that folder at once.
- Pairs that nothing uses (a plan never applied, a configuration the gateway
  refused) are removed after 24 hours: at panel start, every six hours, after
  each import, or on demand (`POST /api/v1/certificates/prune`
  `{"older_than_seconds"}`, `ployrix-gateway certificate prune`; audited as
  `certificate.imports_pruned`). A pair named by the running configuration
  or by any applied version (a rollback target) is never removed; links are
  never followed and nothing outside `<state>/certificates` is touched.

## Application presets

`p` on a route (the panel's **App** button on a route row, `app setup` on the
command line) asks for the kind of application and what it needs. The
server's preset engine (`POST /presets/plan`) sets the route up from the
gateway's own building blocks and keeps its hosts, listeners and other
middlewares:

| Kind | Action | Added to the route |
|---|---|---|
| `wordpress` | `php` (front controller `/index.php`; PHP never runs under `/wp-content/uploads`) | compression, WordPress browser cache, login guard on `/wp-login.php`, page cache with the WordPress rules when the response cache is on |
| `woocommerce` | as WordPress | as WordPress; the page cache also bypasses carts, checkout and accounts |
| `laravel` | `php` (front controller `/index.php`; root is the `public/` folder) | compression, static browser cache |
| `node` | `forward` to the route's upstream or the one named | compression |
| `spa` | `static` with `/index.html` for paths with no file | compression, static browser cache |
| `static` | `static` | compression, static browser cache |

A route that redirects to another origin is refused: set up the route it
redirects to. The preview shows the notes and differences; applying uses
`base` as above.

PHP behind a socket needs one step outside the panel: PHP-FPM from a package
opens its socket for `www-data` only (Debian, Ubuntu), and the gateway's
account gets `Permission denied`. `sudo systemctl edit ployrix-gateway` with
`[Service]` and `SupplementaryGroups=www-data`, then a restart of the
service, lets it in; the preview's notes say so too. On Fedora and Red Hat the
socket belongs to the group `root`, which the service must never have: add
`ployrix-gateway` to `listen.acl_users` of the PHP pool there.

## Middleware sets

A middleware set is a named group of route middlewares (address
allow-list, countries, networks, login guard, rate limit, response cache, request and
response headers, security headers, browser cache, compression, error
pages) kept by the panel and copied onto routes. The gateway has no shared
middleware objects and runs every route's middlewares in its own fixed
order (access checks first); a set cannot reorder them. Credentials and
identity (basic auth, API keys, JWT, introspection, OIDC, LDAP, quotas) and the
origin redirect stay per route and are refused in a set.

- Panel: **Gateway settings → Middleware sets**. **New set** starts from a
  route: tick which of its middlewares to keep, adjust the JSON if needed,
  save. **Apply…** takes routes, shows the server's plan
  (`POST /middleware-sets/<name>/plan`) and applies it with `base`. The
  table shows which routes carry each set unchanged.
- Terminal: the Middleware screen lists the sets above the routes, with the
  routes that carry them; `a` applies a set (plan preview first), `x`
  deletes one.
- Command line: `middleware list`, `middleware save <set> <file>` (a JSON
  object with `description` and `middlewares`), `middleware apply <set>
  <route>… [--dry-run]`, `middleware delete <set> --yes`.

Editing or deleting a set changes no route: routes keep what they got
until the set is applied again. Saving and deleting are audited
(`middleware_set.save`, `middleware_set.delete`, field names only); listing
needs `read` and hides request header values from readers without
`config_write`, as `GET /config` does; everything else needs
`config_write`. A panel keeps at most 200 sets.

## Validation errors

`POST /config/validate` answers every broken rule with its path
(`{"valid": false, "error": …, "errors": [{"path": "routes[0].hosts",
"message": …}]}`). The panel's JSON tab lists them, each with a link that
moves the editor to the field; `config validate` prints one per line.

## Response cache

Statistics (`GET /api/v1/cache/stats`, `read`) show what the cache answered
per tenant and host (HIT, STALE, REVALIDATED, MISS, BYPASS). A purge (`POST /api/v1/cache/purge`, `config_write`)
names a tenant and exactly one of: every page (`all`, of the tenant or of
one host), up to 256 URLs (a host is required), or up to 256 tags. `soft`
marks the named URLs or tags stale, so they are served while they refresh
in the background; everything cannot be purged softly. A user may purge 30
times a minute. Each purge is audited (`cache.purged` or
`cache.purge_failed`) with its kind, never the URLs or tags.

- Panel: **Cache**, purge form; purging everything asks for confirmation.
- Terminal: Cache screen, `p`.
- Command line: `cache purge --tenant <t> --host <h> --url <path>… [--soft]`
  and `cache purge --tenant <t> [--host <h>] (--all --yes | --tag <t>…
  [--soft])`.

## Live traffic by route

`GET /api/v1/traffic/routes` (any signed-in role, `read` for tokens) gives
each route's counters since the gateway started, read from its own
Prometheus metrics and summed over listeners: answers by class (`1xx`…`5xx`),
total, duration sum and count, and p50/p95 estimated from the histogram
buckets the way Prometheus' `histogram_quantile` does. `none` counts
requests no route matched. The answer carries `at_ms`; rates are the
difference between two readings, so a client that polls computes them. A
counter that went down means the gateway restarted: the panel and the
terminal then show no rate for that interval rather than a negative one.

`GET /api/v1/traffic/stream` (same authorization: any signed-in role,
`read` for tokens) is the live form, as Server-Sent Events
(`text/event-stream`, not cached):

- One sampler per panel process reads the gateway's `/metrics` every 2 s,
  only while at least one stream is open, and stops when the last one
  closes. Every stream gets the same pre-serialized event, so ten viewers
  cost the gateway the same as one. The gateway itself does nothing new:
  these are the counters `/traffic/routes` reads, and nothing is computed
  per request.
- `event: traffic` (with `id:`): `{at_ms, interval_ms, routes: [{route,
  total, five_xx, rps, by_class, error_share, mean_ms, p50_ms, p95_ms}]}`.
  Rates and quantiles cover the last interval (p50/p95 from the growth of
  the histogram buckets). The first reading after the sampler starts has
  `interval_ms: null` and no rates; a route seen for the first time, or one
  whose counters went down (the gateway restarted), has `rps: null` for that
  interval; a route that disappeared is left out; a measured quiet route has
  `rps: 0`. A stream that joins gets the newest event at once.
- `event: error` with `{at_ms, error}` when the gateway cannot be read (no
  answer in 5 s, refused, non-2xx). No zeros are sent in its place.
- `: keep-alive` comments every 15 s keep proxies from closing an idle
  stream. At the same moment the stream's session (read only: watching does
  not keep an idle session alive, so the 30-minute idle limit still applies)
  or API token is checked again; when it is signed out, revoked, disabled or
  no longer has `read`, the stream sends `event: end` and closes.
- Limits: 32 streams for the panel, 4 per account; more answer 429 with
  the reason. A slow client skips to the newest events (a 4-event buffer);
  memory does not grow with it.

- Panel: **Traffic → Live traffic by route** opens the stream (a `live`
  mark beside the title). It closes the stream while the page is hidden or
  the view is left, and reconnects when it is shown again. After a failed
  connection it retries after 1, 2 and 4 s; after three failures in a row
  (or `end`) it polls `/traffic/routes` every 5 s instead (`polling every
  5 s`, p95 since start) and tries the stream again every minute. Only
  numbers received are shown: before the first reading the table waits, and
  when the gateway is unreadable the last reading stays with a banner.

### What the stream costs (measured 2026-12-16)

Release binaries on an Apple Silicon Mac (native, loopback, no
containers); the gateway serving about 100 requests a second over 5 routes
throughout; each mode 150 s after 15 s of warm-up; CPU from `ps` cumulative
CPU time, memory from `ps` RSS. Clients are API tokens (4 accounts, since
an account may hold 4 streams). Pollers read `/traffic/routes` every 5 s as
the panel did.

| Clients | Panel CPU | Gateway CPU | Gateway `/metrics` reads | Events received |
|---|---|---|---|---|
| none | 0.03 % | 1.51 % | 0 | – |
| 1 poller | 0.06 % | 1.36 % | 0.2/s | – |
| 1 stream | 0.07 % | 1.50 % | 0.5/s | 75 (one per 2 s) |
| 10 pollers | 0.24 % | 1.62 % | 2/s | – |
| 10 streams | 0.07 % | 0.75 % | 0.5/s | 750 (one per 2 s each) |

- Gateway CPU is the request load; differences between modes (±0.4
  points) are noise of the load generator and scheduler, not the readings.
  The gateway's code is unchanged and does nothing per request for the
  stream.
- The panel's cost grows with pollers (each poll reads and parses the
  metrics) and stays flat with streams (one reading for all). One stream
  reads the gateway 2.5 times as often as one 5 s poller, for 2.5 times
  fresher data; from 3 viewers on, the stream reads less.
- Panel RSS was 33–34 MB in the first three modes and 15 MB in the last two
  for both kinds (macOS compresses idle pages; RSS here is not a useful
  difference). Per stream the panel keeps a 4-event buffer of shared
  `Bytes` (a few KiB per event with a handful of routes).
- Trade-off: one long-lived connection per open Traffic view (bounded to
  32) and a sampler that runs only while one is open, against a reading per
  viewer every 5 s. The page closes its stream when hidden.
- Terminal: see [The terminal's Traffic screen](#the-terminals-traffic-screen).

#### Terminal Traffic screen (measured 2026-12-17)

`ployrix-gateway manage` (release build of the installer, 8.1 MB) in a
130×10 pseudo-terminal on an Apple Silicon Mac, against a debug build of the
panel and gateway on loopback; the gateway serving 100 requests a second
over 4 routes (one unmatched) throughout, and 2 other viewers' streams open
on the panel. Each window 60 s after 15 s on the screen; CPU from `ps`
cumulative CPU time (10 ms resolution), RSS from `ps` once a second.

| Terminal screen | `manage` CPU | `manage` RSS | Panel CPU |
|---|---|---|---|
| Traffic, `LIVE` (stream) | 0.18 % (0.11 s) | 5.2–5.3 MB | 0.05 % |
| Traffic, `POLLING` (stream refused: 4 streams already open) | 0.18 % (0.11 s) | 5.5 MB | 0.08 % |
| Overview (polls every 3 s, no stream) | 0.05 % (0.03 s) | 5.3 MB | 0.08 % |

- The stream costs the terminal no more than polling did, and its memory
  stays flat: at most 4 queued messages, one parsed reading on screen.
- Leaving the Traffic screen closes the stream at once (its socket was gone
  0.5 s after switching to Overview); the panel's sampler stops when the
  last stream closes.
- Prometheus: scrape the gateway's `/metrics` directly for history and
  alerting; the panel keeps no traffic history of its own.

### The terminal's Traffic screen

`ployrix-gateway manage` reads the same stream while the Traffic screen is
in front, on a thread of its own, and closes it when another screen is
shown (it reopens on return). It keeps only aggregated per-route numbers,
never per-request events. Between the reader and the screen sits a queue
of at most 4 messages; when it is full the oldest reading is dropped, so a
busy terminal never makes it grow. Lines are limited to 256 KiB and events
to 1 MiB; a longer one ends the connection.

The title shows the mode:

- `LIVE`: readings arrive (one every 2 s); rates and p50/p95 cover the last
  interval.
- `STALE`: the last reading is older than 10 s, the panel reported that
  the gateway cannot be read (`event: error`, shown in the status line), or
  the connection dropped and is being reopened. The last numbers stay.
- `POLLING`: after 3 failed connections in a row (retried after 1 and 2 s)
  or `event: end`, the screen polls `GET /traffic/routes` every 5 s as
  before (rates between two readings, p50/p95 since the gateway started)
  and tries the stream again every minute; a reading switches it back to
  `LIVE`. A refused stream (for example 429 when the account already has
  4 open) says why in the status line.
- `CONNECTING`: before the first reading.

What it costs: [Terminal Traffic screen](#terminal-traffic-screen-measured-2026-12-17).

## Live requests

Requests as one gateway answers them: time, client, method, host, path, route, upstream and target, status, time to the answer, and for a refusal the rule behind it. The panel page is Diagnose → Live requests; the command is `traffic requests`.

`POST /api/v1/requests` with `{"node"?, "after"?, "filter"?}`. Without `node` it is the gateway this panel sits on. The rest is the gateway's own `POST /requests` ([CONFIGURATION.md, section 15](../CONFIGURATION.md#15-admin-api)), and refused requests also get `reason`, the words for `why`.

- Permission `requests`: owners, administrators, operators, and tokens with that scope. `read` is not enough: the list shows visitors' addresses.
- The audit log gets `requests.watched` with the gateway's name and the filter before the first answer, once in 10 minutes for each account, gateway and filter. A filter the gateway does not know, or one over 2 KB, is refused and shows nothing. More than 60 new filters a minute answer 429.
- The gateway keeps requests only while it is asked. The page asks every 2 s, stops when it is paused or out of sight, and holds the newest 500.
- Query strings, headers, cookies and bodies are never shown.

```sh
ployrix-gateway traffic requests --refused
ployrix-gateway traffic requests --host shop.example.com --status 5xx
ployrix-gateway traffic requests --slow 500 --node eu-2
```

The command runs until Ctrl-C, or until `--limit <n>` requests were shown. `--json` prints one object for each line.

## Route Inspector

Which route a request gets, asked of the running gateway (its `POST /explain`, the routers' own lookup), so the answer is what traffic gets. Read-only; any token with `read` may ask.

- Panel: Traffic → Route Inspector. Paste a URL (or host and path), pick a method, add headers if routes match on them. Each listener shows the chosen route, what it does (action, target, middlewares) and the other routes for the host with what each needs (prefix, methods, header names, priority).
- CLI: `ployrix-gateway-admin route explain <host> <path> [--method POST] [--header name=value]…` (`--json` for the raw answer).
- API: `POST /api/v1/inspect` with `{host, path, method?, listener?, headers?}`.

- Terminal: the Inspector screen (`Tab` or the palette, then `i`): host, path and method, sent as `route explain` sends them. It asks no headers, so routes that match on a header value show as rivals.

Header values are sent only to the inspector and never stored or shown back; route header conditions are shown by name only.

## Topology

Panel: Traffic → Topology. Terminal: the Topology screen (after Traffic),
the same reads and the same tree, one line per node, coloured by health
(✓ healthy, ✕ unhealthy, `n/m healthy` beside each upstream), with each
route's middlewares (switched-off ones marked) and its mirror. The panel's
Topology view draws how traffic flows: each listener, the hosts it serves, every route for a host (path, methods, header names, priority) and where it goes (upstream with its targets, folder, status or redirect), longest path first. Target health comes from the gateway's status (red ✕ for an unhealthy target, the healthy count beside the upstream); without the gateway the structure is still drawn, without health. On HTTPS listeners a host no certificate names is flagged. Upstreams no route uses are listed at the end. Header values are never shown.

## Gateway nodes

One panel can feed several gateways (ADR G0010, G0013): it stays the only writer, and every version it applies goes to the primary gateway (`--gateway-admin`) first, then to each node in name order, one at a time. The rollout is sequential, not atomic: it stops at the first node that fails, and the nodes after it keep their version and show as drift (each apply's audit entry lists every node's step). Every 30 seconds, and on demand, the panel pushes the running version to drifted nodes: one restarted without its state, or changed by someone else.

Every push carries the version id as a monotonic sequence (`X-Config-Sequence`) and the SHA-256 of the body (`X-Config-Digest`). A gateway refuses a body that does not match its digest (400) and a sequence older than the one it runs (409), also after a restart (the sequence is saved in its `--state-dir`). Drift is a node whose reported digest is not the running version's.

Two kinds of node:

- **Local** (loopback or a Unix socket on the panel's host): added and removed on that host, never over the API, because they name a token file there. `ployrix-gateway-admin node add <name> --address <127.0.0.1:port|unix:/path> --gateway-token-file <file>` checks that the node answers with that token first; `node remove <name>`.
- **Remote** (another server, mutual TLS 1.3): see [Remote nodes](#remote-nodes) below.

Panel: Overview → **Gateway nodes** lists each node's kind, admin address, state (in sync, drift, not ready, unreachable, with warnings such as a certificate about to expire or a retry waiting), the revision it runs, its site content (releases in sync, missing ones by name, or why they cannot be sent; see [HA.md → Static site content](HA.md#static-site-content)) and, for remote nodes, the days left on its management certificate. **Sync drifted nodes** is offered to configuration writers; **Invite remote node** and **Remove** to accounts with the settings permission (removal asks first).

Terminal: the Nodes screen shows the same list and pending invites (never their codes); `s` syncs after a confirmation.

CLI over the API: `node list` (exit 5 when a node is not in sync), `node sync`. API: `GET /api/v1/nodes` (read; nodes and, for accounts with `settings`, pending invites; never codes or token paths, and the address of a gateway on this server for owners only), `POST /api/v1/nodes/sync` (config_write) answers one step per node (`applied`, `in_sync`, `waiting`, `failed`, `not_tried`, `held`, with `attempts`), `POST /api/v1/nodes/invites` and `DELETE /api/v1/nodes/{name}` (settings).

Retries are bounded: a node that cannot be reached is tried twice per rollout, one second apart; a node that refuses a document is not retried. The scheduled reconcile leaves a failing node alone for 1, 2, 4 … up to 10 minutes; it goes on to the next node after one that fails, and begins with those that took no time lately. A sync somebody asks for tries nodes in this pause too, in name order up to the first that fails. One node takes at most 30 seconds of a rollout, no further node is started after 40 (the rest are `waiting`), and one node takes at most a twentieth of the time the scheduled reconcile keeps changes of the configuration waiting. Site releases that need longer go on being sent in the background, one sender a node; the node is `waiting`, which is no failure: the nodes after it get the version, and a version that needs none of these releases reaches the node at once. What a node answers is read up to 32 MiB, and only the parts the panel uses are kept.

### Remote nodes

1. On the panel: **Invite remote node** (or `ployrix-gateway-admin node invite <name> --address <host:port>` on the panel's host). The name is lowercase letters, digits and `-`; the address is the node's admin API on a private network. The code is shown once and works once, for 30 minutes. Wrong attempts are refused and counted against the address that sends them (five, then growing waits); they do not withdraw the invite, so knowing a node's name is not enough to spoil its enrollment. An account that is not an owner cannot invite a node at an address on the panel's own machine, a link-local or a cloud metadata address (as written, or as a name resolves); an owner can.
2. On the node: `ployrix-gateway-admin node enroll --panel https://panel.example.net/ [--dir /etc/ployrix-gateway/node] [--panel-ca <pem>]`, then paste the code when it asks (or give `--invite-file <file>`). The code is never an argument, so it never shows in the process list or shell history. The node makes its own P-256 key (it never leaves the node), the panel signs a 90-day certificate for `<name>.nodes.ployrix-gateway.invalid` with `serverAuth` only, and the command writes the key (0600), the certificate, the panel's node CA, the admin token (0600, derived from the invite on both sides) and a renewal secret (0600). The invite never crosses the network: both sides prove they hold it with HMAC-SHA256, so a forged or tampered answer is refused and nothing is written. When the gateway runs under an account of its own (`User=` in its unit), make the folder first and give it to that account (`install -d -m 0700 -o ployrix-gateway -g ployrix-gateway /etc/ployrix-gateway/node`): run as root, `enroll` and `renew` give every file they write to the folder's owner, so the gateway can read them. The shipped `ployrix-gateway.service` has `DynamicUser=yes`, an account that exists only while it runs and cannot own the folder: create one (`useradd --system --shell /usr/sbin/nologin ployrix-gateway`) and name it in a drop-in (`systemctl edit ployrix-gateway.service`, `[Service]`, `User=ployrix-gateway`).
3. Start the node's gateway with the flags `enroll` prints: `--admin <private-address>:9901 --admin-tls-cert … --admin-tls-key … --admin-client-ca … --admin-token-file …`. Its admin API then speaks TLS 1.3 only and accepts only the panel's client certificate (`clientAuth`, from the node CA); the bearer token is still required. It gets the running version within 30 seconds.
4. Renew before expiry: `ployrix-gateway-admin node renew [--dir …]` on the node, weekly; `deploy/systemd/ployrix-gateway-node-renew.{service,timer}` do it for `--dir /etc/ployrix-gateway/node`. It makes a new key, the panel signs it, and the gateway uses the new pair for new admin connections without a restart. Each renewal request is good once: the panel remembers the request's nonce with the node and refuses the same request again (a recorded renewal cannot be replayed to rotate the node's certificates). The panel shows a warning from 30 days before expiry.
5. Remove: **Remove** (or `node remove <name>` on the panel's host). The panel records the node's certificates as revoked and no longer accepts them (it pins the serials it issued to each node); renewal is refused; the node keeps serving its last configuration. Enrolling it again needs a new invite.

The node CA is used only for node management, never for websites, and its key and the panel's client key are sealed in the panel's database like other secrets. The panel's client certificate is renewed automatically 30 days before expiry. The WAF sidecar, if managed, follows the primary gateway only.

## Middleware order

A route's access checks (IP deny and allow lists, countries, networks, rate limit by address,
login guard, redirect) can be reordered and any middleware switched off
without losing its settings; authentication, authorization, the WAF, the
cache and the upstream keep the gateway's fixed order, so no arrangement can
let a request past them. Panel: route editor → **Order** (drag, arrows or
Alt+↑/↓, a live preview from the gateway's own phase model). Terminal: `o` on
the Routes screen. The Route Inspector shows the effective order. Details:
[MIDDLEWARE_ORDER.md](MIDDLEWARE_ORDER.md).

## Static sites

Start the panel with `--sites-dir <folder>` (a folder of its own, for example `/srv/ployrix-sites`, readable by the gateway's account; system folders and the panel's own files are refused). Then **Static sites** in the sidebar:

- **Upload release**: a `.tar.gz`, `.tar` or `.zip` of the built site (at most 256 MiB, 1 GiB unpacked, 20,000 entries, 20 releases per site). Each upload becomes a new release that never changes; when everything is in one top-level folder (`dist/`), that folder is the site.
- **Serve…** points a static route at the release and applies the configuration as a new version, so the switch is atomic on the gateway and **rolling back** is a version rollback (History and rollback) or serving an older release.
- Terminal: the Sites screen lists sites, releases and the routes serving each; `s` serves the selected release on a route (validated, previewed, applied only after `y`, the same document as `ployrix-gateway-admin site serve`). Uploads and deletes are not offered there.
- **Delete** removes a release or a site that the running configuration does not serve. A version that names a deleted release can no longer be applied (409), so the site keeps serving what it serves.

An upload has 15 minutes to arrive; one that stalls is answered 408, its partial file is removed and its place among the two uploads in progress is free again. Receiving and writing the archive does not hold up other requests.

Safety: archives are unpacked into a staging folder, confined by file descriptor (`openat` without following links), and become visible only when renamed into place; a staging folder or upload left by a crash is removed when the panel starts. Links, hard links, devices, pipes, absolute names and `..` refuse the whole upload; hidden names (`.env`, `.git`, macOS `._*`, `__MACOSX`, `Icon`) are left out, `.well-known` excepted; names with control characters and folders with contents of their own refuse the upload; headers, padding and folders an entry only names on its way count toward the limits; nothing is unpacked that would leave less than 512 MiB (or a twentieth of a smaller disk) free (`507`); files get mode 0640 and folders 0750 (set on the open handle, whatever the umask) with the sites folder's group (the gateway's), set by the panel on each entry's own handle and never through a setgid bit, so the gateway reads them and other accounts do not; zip entries are checked against their CRC-32. Files in the sites folder are only ever served as static files: a PHP route whose root is in it is refused for everyone, owners included. Releases in the sites folder are roots any configuration writer may use (like `/var/www` and `/srv`).

API (config_write to change, read to list): `GET /api/v1/sites` (sites, releases, which ones are served, limits), `POST /api/v1/sites` `{name}`, `POST /api/v1/sites/{site}/releases` (the archive as the request body), `DELETE /api/v1/sites/{site}/releases/{id}`, `DELETE /api/v1/sites/{site}` (neither while the gateway cannot say what it serves). Every change is audited (`site.created`, `site.release_uploaded`, `site.release_refused`, `site.release_deleted`, `site.deleted`).

Releases live on the panel's host. Every release has a content manifest (`<id>.files`: SHA-256, size and path of each file) and its content digest (`<id>.digest`, the SHA-256 of the manifest), shown shortened on the Sites page, in `GET /api/v1/sites` (`content_digest`) and in `site list`; releases uploaded before manifests get theirs the first time a node needs them. Further gateway nodes started with `--content-dir` at the same path as `--sites-dir` receive the releases a version serves before the version itself, and refuse a version whose releases they do not hold: see [HA.md → Static site content](HA.md#static-site-content). Deleting a release (or site) in the panel also deletes unused copies on those nodes (best effort; the outcome per node is in the audit entry).

## Retries and traffic mirroring

Routes → edit a forward route → **Retries & mirror**. A route's retries are off unless turned on (what the gateway sends again in any case: CONFIGURATION.md → RetryPolicy); only requests without a body and with an idempotent method are retried, before anything reaches the client, within the route's budget (by default at most 20 % of its requests per 10 s, at least 3 per second). A mirror sends a share of the route's requests to a second upstream of the same tenant; credentials and the query string are never copied, writes and bodies only when turned on, and the client never waits for it. The routes table lists both next to the middlewares, and the Route Inspector shows them for the chosen route. Field reference: CONFIGURATION.md → RetryPolicy, MirrorPolicy.

## Import from another proxy

The migration assistant reads an NGINX, Traefik or Caddy configuration and plans the same upstreams and routes, with a report of everything it did not convert and why. It never runs or follows the text: included files, certificate files and password files are not read.

- Panel: Routes → **Import…**: choose the source, paste the text or pick a file (at most 256 KiB), Preview, then Apply. The report lists items to review (with where they are and why) and, folded, settings the gateway's own defaults already cover. It names a header, a variable or a condition without its value, and an address without the password in it (`…` and `***` stand for them).
- CLI: `migrate nginx|traefik|caddy <file> [--tenant <t>] [--agree-tos [--email <address>] [--staging]] [--dry-run]` prints the report and the routes, then applies (or not, with `--dry-run`). With `--json` the answer holds the report as `report`, in the form below.
- Sites with HTTPS need a listener for it and a certificate each. Where the configuration has no HTTPS listener, the import adds one on port 443 beside the plain one on port 80. Where automatic certificates are off, it turns them on once Let's Encrypt's terms are agreed to (a tick in the panel, `--agree-tos`); without that, sites that need a certificate are left out and named in the report. Neither is added when no imported site uses it.
- API: `POST /api/v1/migrate/plan` with `{source, text, tenant?, acme?: {agree_to_terms, email?, staging?}}` (config_write; certificates as well when HTTPS sites add ACME certificates) answers the plan, its changes and `report: {routes, upstreams, not_converted: [{at, what, reason, harmless}]}`.

What each source gives:

| Source | Input | Converted |
|---|---|---|
| NGINX | `http` block or `server` blocks, with the sites in it: an `nginx.conf` that only includes them is refused with the command that puts all into one file | `upstream` (weights, `least_conn`, `ip_hash`), `server_name` (exact, `*.x`, `.x`), `listen … ssl`, prefix, `=` and expression locations, `proxy_pass` (with a path: prefix rewrite), `return` (status, HTTPS redirect, redirect to another origin with `$request_uri`), `root`/`index`/`try_files … /index.html`, static `proxy_set_header` and `add_header`, `allow …; deny all`, `gzip on`, `limit_req` with a `limit_req_zone` per client address (`rate=` in r/s or r/m; `burst` added to the bucket), `if` about how a visitor came or by which name (see below). The `stream` block: `listen` (also `udp`), `proxy_pass` to an address or an `upstream`, `map $ssl_preread_server_name` with `ssl_preread on`, `proxy_protocol on`, `proxy_timeout`; listeners are added for its ports |
| Traefik | dynamic configuration as JSON (YAML: `yq -o=json`), or `/api/rawdata` | `Host`, `PathPrefix`, `Path`, `Method` rules with `&&`, `\|\|` and parentheses; `loadBalancer` services; `redirectScheme`, `redirectRegex` from HTTP to HTTPS (`^http://(.*)` → `https://${1}`) or from www to the apex with the path kept (`^https?://www\.example\.com/(.*)` → `https://example.com/${1}`, or `^https?://www\.(.*)` → `https://${1}`), `stripPrefix`, `stripPrefixRegex`, `addPrefix`, `replacePath`, `replacePathRegex` (one of these per router), `headers` (custom headers), `ipAllowList`, `compress`, `basicAuth` (bcrypt), `rateLimit` per client address (whole-second periods up to 1 h), `chain`. TCP and UDP routers: `HostSNI` rules joined with `\|\|`, `tls` and `tls.passthrough`, `loadBalancer` services with `address`, `tls` and `proxyProtocol`; a listener with the entry point's name must exist |
| Caddy | JSON (`caddy adapt --config Caddyfile`) | host, `path` (with `*` anywhere) and `path_regexp` matchers, `reverse_proxy` (with `lb_policy`), `handle_path`, `redir`, `respond`, `file_server` with `root`, `encode`, `header`, `basic_auth` (bcrypt, as `caddy adapt` writes it or base64), also for some paths only (`basic_auth /admin/* {…}`, `header /api/* …`: added to the later routes for those paths); servers that speak TLS (all but those on the HTTP port, `http_port`, unless `auto_https` is off) get ACME certificates and Caddy's HTTP → HTTPS redirect |

Expressions for paths (`location ~`, `~*`, `PathRegexp`) become `path_regex`, in the order the source tries them.

Not converted, always reported: expressions in rewrites and host names, other conditions (`if`), named locations, variables and placeholders in addresses or headers, password files, forward authentication in NGINX (`auth_request`) and Caddy, other middlewares with no counterpart, TCP and UDP in Caddy (its layer4 module).

What the source serves by HTTPS alone is never put on a plain HTTP listener. A name that is served there and has nothing for plain HTTP, in the source or of your own, gets a redirect to HTTPS (308): in the source that is often done for all names at once, by a default server or a setting of the entry point, which the import cannot see or does not carry over. Caddy servers with `disable_redirects` get none.

An import is made not to serve what the source refused. Where something that may restrict access is not converted, the route it covered answers 403 (or 404 for `internal`) instead of being left out, which would let a broader route serve its paths; a handler with no counterpart answers 503. It is a translation all the same: read the report, and try what must stay closed before you move visitors. In detail:

- NGINX: an `if` that asks how a visitor came (`$scheme`, `$https`, `$server_port`, `$ssl_protocol`) or by which name (`$host`, `$http_host`) is settled when the text is read, also through `map` and `set`: a server's lines are read once for each kind of visitor its conditions tell apart. So `if ($scheme != https) { return 301 … }` in a server for both ports becomes a redirect on plain HTTP and the site on HTTPS, and the two servers certbot writes become what they do. A variable that some conditions may have changed is followed with each value it may have. What depends on the request is not guessed: a variable that may also be written by a group of an expression, a location that hands requests on by a `rewrite`, a script that runs before or another directive (`auth_request_set`, `geo`), and the port of a server that only some visitors reach by the usual one. An `if` about it that refuses closes its scope (403); one that sends to HTTPS does so with everybody who comes by plain HTTP.
- NGINX: an `if` about the header by which a proxy in front says how visitors came (`$http_x_forwarded_proto`, `X-Forwarded-Ssl`, `CF-Visitor`, `CloudFront-Forwarded-Proto` and others) becomes routes with that header as a condition, tried before those without it, for plain HTTP and for HTTPS: the proxy may speak either to this server. There is one for each value and each expression that has an answer of its own, and one for any other value where that has. Two such headers are read together, and several lines of one are one value, as in NGINX. Where the header does not tell (an expression with look-around, or one of two that may both be found), the condition is treated like the unknown ones above and named, but nobody of whom the proxy says that they came by HTTPS is sent there again. As in the source, the header is believed whoever sends it. The report says so for each site: put the proxy's addresses in the listener's `trusted_proxies`, and let nobody else reach the port.
- NGINX: beside routes of your own on the same host, each route that needs such a header stands right before the imported one for the same path. A path that your own route serves stays with it, and the report names it. Where yours asks for another header or a parameter, only a route that refuses or redirects is put before it. A redirect to HTTPS for a header the assistant does not know is left out for those who come by HTTPS already, and the report names it.
- NGINX: a server without a name of its own (`server_name _`) is for every other name. One that only sends to HTTPS, or refuses, is not missed: the gateway does both by itself. Another is reported, and a route for `*` is left to you.
- Whether a server speaks TLS is decided as the sources do it: in NGINX for a socket as soon as one server of it says `ssl` (or `quic`), and with the older `ssl on;`; in Caddy for every port but `http_port`, when it has a name to get a certificate for or `tls_connection_policies`. A name whose connections those policies refuse answers 403.
- TCP and UDP: a port or router with rules for who may connect (`allow`, `deny`, `ssl_verify_client`, `ClientIP`, middlewares, client certificates) or with anything the assistant does not know is left out as a whole. Its port stays closed, unless a listener of yours has it already: then only the route is missing. A server that ends TLS with files of its own (`listen … ssl`) is left to you, because the files are not read.
- TCP and UDP: names that are left out take what is wider with them. Where the router for `db.example.com` is not converted, `*.example.com` and the route for all names on that listener are left out too, as they would get its connections. The report names each. Where an NGINX server is not converted, the others on its address and port are left out too; when its `listen` cannot be read, all of the same kind (TCP or UDP) are.
- TCP and UDP: a server on one address (`listen 10.0.0.5:5432`) is not put on a listener that takes the port on all addresses, and one for IPv6 only (`listen [::]:5432` alone) is left out: a listener for all addresses takes IPv4 too.
- Access rules, authentication and `internal` are inherited from the `http` level, each kept on its own: `auth_basic off` lifts only `auth_basic`, never `internal` or `limit_except`. Nested locations are converted with what they inherit.
- A location that restricts access and has nothing the gateway can do (its files come from another handler) becomes a route that answers 403. One that restricts nothing answers 404, or 503 when it goes on in a named location or by a `rewrite`: NGINX does not look for a broader location either.
- NGINX: a redirect that may lead to a sign-in page (302, 303, 307, a `return` with a variable, `rewrite … redirect`) and cannot be converted answers 403, also in front of a `proxy_pass`; one for some paths only (`rewrite ^/admin/ /login redirect`) closes these paths. A permanent one answers 503 in the same way. So do paths a `rewrite … last` sends to a location that refuses clients or only answers, also in several steps (403); inside an `if` it closes the location. `rewrite ^ https://$host$request_uri? permanent` becomes an HTTPS redirect.
- A path that `path_prefix` cannot name (`/ürün`, `/a b`, `/.`) becomes a path expression. One no request can have (`/x/../y`, `//x`) is left out.
- NGINX: where `/x` and `/x/` are two locations, the second gets all paths below and the first the path itself. A nested location for paths a location beside its parent is closer to is never reached in NGINX and not converted. A name with a dot before it (`.example.com`) is left out, as in NGINX, when an earlier server on the same port has `example.com` or `*.example.com`; after `*.example.com`, later servers do not get `example.com` either.
- An expression that cannot be converted (nested in another location, look-around, back-references) and refuses clients (`deny`, authentication, `return 403`) closes the whole server. One that hands scripts to FastCGI, uWSGI or SCGI (PHP) closes the server's static routes, so sources such as `wp-config.php` are never sent as files. One that refuses only hidden files (`location ~ /\.`) changes nothing for static routes, which refuse hidden files anyway, but closes a server that proxies.
- Prefixes match inside names in NGINX (`location /admin` also covers `/admin.php`), Traefik (`PathPrefix(/admin)`) and Caddy (`/admin*`); the gateway matches whole path segments. A refused or restricted one becomes a path expression (`^/admin`) where another route would serve the rest. Beside routes of your own on the same host, expressions are left to you: imported routes that would serve such paths answer 403 until then.
- NGINX: a directive the assistant does not know closes its scope (403), because it may be a sign-in module (`auth_jwt`, `auth_pam`, a firewall). Set to `off` it does not. Directives next to the `http` block are only reported.
- NGINX: `allow` and `deny` lists beside `real_ip` close their scope: they are about an address in a header, and here the listener's `trusted_proxies` decide who the client is.
- One server is converted for each host name and scheme, as the sources have one per port: the one on 80 or 443, else the one with the widest address. An NGINX server on `[::]` alone is for IPv6 only and gives way to one for every address. The report names the others. It also names a host name that NGINX refuses or redirects on some address, because the name's own server does not listen there: the gateway serves a name on every address alike.
- Caddy: patterns ignore letter case, so a route that refuses `/admin/*` refuses `/ADMIN/x` too. A pattern that cannot be converted (placeholders, `%`, sets of characters) closes the paths around it when it refuses clients. A sign-in or an unknown handler in a `route` or `handle` block holds for what follows it, as in Caddy. Two different `basic_auth` on the same path answer 403, since a client had to pass both.
- Caddy: `forward_auth` (a `reverse_proxy` whose `handle_response` goes on after a good answer) is not converted. The routes behind it answer 403 until you add `forward_auth` to them by hand.
- Caddy: a route without a host applies to every name of its server, in the order of the source, and a wildcard's restriction that comes first holds for the names under it too.
- NGINX and Caddy: a name with a server of its own beside a wildcard (`a.example.com` and `*.example.com`) answers 404 where its own server has nothing for a path. The wildcard's server does not take over. When only the wildcard's server listens on the usual port (80 or 443), it answers for the name, as in the source.
- An `if` about the visitor in NGINX that hands the request to another backend or script closes its location, because the visitor may be refused there.
- On a host where you have routes of your own, a restricted prefix is not turned into an expression, as it could take paths from them. The report names the other spellings (`/admin.php`) to look at.
- A text that needs too much work (hundreds of names times hundreds of locations, very many expressions or long lists, more than 10,000 TCP and UDP servers) is refused as a whole. Split it per site.
- Request bodies: a limit of the source is taken over (`client_max_body_size`, Traefik's `buffering.maxRequestBodyBytes`, Caddy's `request_body`). Traefik and Caddy have none by themselves, while the gateway stops at `limits.max_request_body_bytes` (100 MiB): raise it where larger uploads are expected.
- Traefik: an `ipAllowList` with an `ipStrategy` makes the router answer 403: it is about an address in a header.
- Traefik: a router that sends plain HTTP to HTTPS counts too where it names no host or its rule is not converted (`Header`, `HostRegexp`, a negation). Where it is not known which visitors it takes, all of them are sent to HTTPS, for the names that have a router for HTTPS. Names without one stay on plain HTTP, because a proxy in front may end their HTTPS, and the report says so.
- An `include` of a file the assistant does not know closes its scope until you paste the file's content in its place; `proxy_params`, `fastcgi_params`, `mime.types` and similar files of settings are only reported.
- A refusing `if`, an `alias`, an unconverted `proxy_pass`, `fastcgi_pass` or other handler closes or answers 503 for its path rather than falling back to files.
- A server that listens only on loopback gets an allow list for loopback; one bound to another single address answers 403 (the gateway serves every address). The same applies to Caddy `listen` addresses and to Traefik routers on entry points other than `web` and `websecure`.
- Traefik: a `basicAuth` user that cannot be read, an empty user list, an empty `ipAllowList` two different allow lists or two sign-ins (two `basicAuth`, or one beside a `forwardAuth`) on one router make the router answer 403. Caddy: a matcher other than host, path and `path_regexp` (`remote_ip`, `not`, headers), authentication with no readable account, and plugin handlers (rate limits, forward authentication) do the same.
- NGINX: `deny` lines before the first `allow` become an `ip_denylist`; one after an `allow` (an exception to a denied range) closes the location (403), and so does a `deny` where `real_ip` is used: set the listener's `trusted_proxies` first.
- Traefik: the `accessControl*` options of a `headers` middleware become `cors`. Origins given as regular expressions, or `*` with credentials, are reported and not converted: browsers then get no permission.
- Sticky cookies (Traefik `sticky.cookie`, NGINX `sticky cookie`, Caddy `lb_policy cookie`) become `sticky` with their name and lifetime. The values differ, so each visitor is balanced once more.
- Client certificates are not converted. An NGINX server or location with `ssl_verify_client` (any value but `off`), a Traefik router whose TLS options have `clientAuth` or are not in the configuration, and a Caddy server with `client_authentication` answer 403 until you add `client_certificate`. Traefik's *default* TLS options are only reported when the configuration does not have them, as `/api/rawdata` never does: if yours have `clientAuth`, add `client_certificate` before you apply.
- Traefik: a `forwardAuth` becomes `forward_auth`, its `address` an upstream. One at an `https://` address, a second one on the same router, one beside `basicAuth`, one with `authResponseHeadersRegex` or one after a middleware that changes the path makes the router answer 403. Its other options without a counterpart are reported.
- Traefik and Caddy: settings count in any letter case (`PassHostHeader`), as in those programs. One that is there twice in different letters stops the import: which of the two counts is not known.
- Traefik: a setting of a router that the assistant does not know makes the router answer 403 (TCP, UDP: leaves it out), and the report names it. So does a protected router without a service.
- Traefik: routers are read in the order of their priority (their own, or the length of the rule), and one that a higher priority hides is left out. When a router that may refuse visitors has a rule that cannot be converted, its hosts answer 403 as a whole (every host, when the rule does not name them). A router without `tls` of its own that listens on both `web` and `websecure` is kept on both when it is protected or sends plain HTTP to HTTPS; any other is served by HTTPS alone. A route whose backend is not converted answers 503. Middlewares of an entry point are only visible in `/api/rawdata`.
- Traefik: a `rateLimit` by header, host or forwarded address (`sourceCriterion`), a period under a second, another `redirectRegex`, a `stripPrefix` that does not match the rule's `PathPrefix`, two middlewares that change the path, or a `replacePathRegex` whose expression neither begins with `^` nor ends with `$` (Traefik replaces every place it is found in, the gateway the first) make the router answer 403. NGINX: a `limit_req` whose zone counts something other than the client address, or several `limit_req` in one location, close the location (403).
- A rate limit the source counted once for several routes (an NGINX zone used by several locations, a Traefik router with several rules) is counted per route by the gateway; the report says so.
- Caddy runs routes in order and stops at the first that answers; a later route for the same requests (one sorted after a catch-all `handle`, a `handle /admin/public/*` after `handle /admin/*`) is never reached there, so it is reported and not converted (the gateway would prefer its longer path). A route whose matcher is not converted refuses everything on its paths, so what Caddy serves there after it is reported and not converted either. Two converted routes for the same host and path keep the first, with a note.
- Caddy: what a `handle` block matches and nothing in it answers (`handle /metrics {}`, or `handle /admin/*` with a proxy for `/admin/public/*` only) is not for the blocks after it. Caddy sends an empty page there; the import makes a route that answers 404. The same goes for the other routes of a `group` after the first that matches, and for a name whose own site answers nothing beside a wildcard's.
- Caddy: what follows a `route` or `handle` block in the same handler list gets the requests the block leaves, with the sign-in that came before it.
- Caddy: a redirect the import cannot make (to one fixed address, with another path) answers 503, and a temporary one (302, 303, 307) answers 403: it may lead to a sign-in page.
- Traefik's `tls` section (certificate files, options, stores) is reported: HTTPS uses ACME or an imported certificate.
- A source that would take more than 100,000 conversion steps is refused as a whole, never returned in part.

The names of sites with HTTPS get an ACME certificate each, so that one that does not lead here yet holds up no other. With more than 100 names, or more than 20 under one domain, the names of a site share one, as authorities give out only so many a week. A name with a `*` needs DNS validation (`acme.dns_provider` or `acme.dns_hook`) or a certificate of your own; without either its site is reported and left out. On an installation without HTTPS the import also adds the listener on port 443 and, once Let's Encrypt's terms of service are agreed to (a tick in the panel, `--agree-tos` on the command line), automatic certificates; without the agreement those sites are reported and left out. Ids start with `import-`. Importing the same text again changes nothing, and a longer one adds what is new. A host whose imported routes are not what the source says now (you set a password on one since, deleted one, or the source changed) keeps the routes it has, and the report names them: to take the source's, delete them and import again. Only routes for HTTPS are added to a host that has none, as they may have had to wait for a certificate. Upstreams an earlier import made are not changed either. A host and path that one of your own routes already serves is reported, never taken.

Known differences after an import: the gateway forwards the client's `Host` to backends (NGINX sends the upstream's name unless `proxy_set_header Host` is set); over the limit it answers 429 (NGINX's `limit_req` default is 503); response headers of a route are added to the backend's answers, not to the gateway's own refusals (403, 401, 429); it keeps a double slash in a redirected path (Traefik merges it); and it answers 404 to a `Host` no route names, where NGINX's default server or Caddy's HTTP → HTTPS redirect would redirect to that host (the names of imported HTTPS sites have a redirect of their own).

End-to-end check: `scripts/migrate-e2e.sh` runs the real NGINX, Traefik and Caddy (Docker, local images only) with the fixtures in `tests/fixtures/migrate/`, imports the same configurations through the panel's API and the CLI into a debug gateway (HTTPS certificates from Pebble), compares the answers to a fixed set of requests (redirects, load balancing, headers, compression, prefix strip and rewrite, basic auth, allow lists, rate limits, unsupported directives), checks that no refusal becomes an open route, that HTTPS-only sites stay off plain HTTP but for their redirect, and that no redirect leaves the imported hosts, then rolls back and checks the earlier answers return. Each remaining difference is listed in the script with its reason.

## Canary rollout

A canary is one or more targets of an upstream that get a share of its new requests. The panel does it with the gateway's own target weights; nothing new runs in the gateway, and each step is a configuration version you can preview and roll back.

- Panel: Upstreams → **Canary…** on a row. Tick the canary targets (or add new addresses), then pick a step: a share (1, 5, 10, 25, 50 % or any whole percent), **Promote** (only the canary targets stay, weight 1) or **Abort** (the canary targets leave; the others keep their weights).
- CLI: `rollout set <upstream> <percent> --canary <address>…`, `rollout promote <upstream> --canary <address>…`, `rollout abort <upstream> --canary <address>…`; `--dry-run` shows the plan only.
- API: `POST /api/v1/rollouts/plan` with `{upstream, canary: [addresses], percent}` answers the planned document, its changes and `share` (the share the whole-number weights give); apply it with `PUT /api/v1/config` and its `version` as `base`.

Weights are chosen within the gateway's bounds (1–1000 per target, 65,536 per upstream), so with many targets the share can differ slightly from the one asked; the plan says which. With round robin the share is exact over each cycle; with least connections it is approximate; with consistent hashing it is a share of client addresses. An upstream with no health check gets a note: a failing canary keeps its share until you abort. Route-level canaries by header (for example `x-canary: 1` to a separate upstream with a higher priority) are ordinary routes and need no rollout.

## Security Center

Users and access → Posture lists the panel's own posture. It names accounts, so it needs the `users` and `audit` permissions (owners and administrators).

| Check | Looks at |
|---|---|
| PNL-001 | the panel address: no TCP listener at all (ok, terminal mode), HTTPS (ok), local HTTP (recommendation), plain HTTP on the network (critical) |
| PNL-002 | whether `--allow` limits who reaches the panel |
| PNL-003 | folder browsing roots |
| PNL-004 | the gateway control channel (Unix socket or loopback) |
| PNL-005 | whether applications answer at the panel's host name too (recommendation; not listed otherwise). Browsers send the panel's cookie to every port of a host name |
| ACC-001 | active accounts without a second factor |
| ACC-002 | passwords found in breach lists at sign-in |
| ACC-003 | a single owner (recovery depends on the host); critical when the web panel is on and no enabled person's owner is left (nobody can sign in as an owner); ok in terminal mode when the owner is the terminal-management account, which never counts as a person's owner |
| TOK-001 | tokens with write access unused for 30 days (a token of the terminal account is reported as TRM-001 instead) |
| TRM-001 | installations with the terminal-management account (terminal mode, and panel mode with root's socket): ok with root's socket and no token; warning when the socket is off or the terminal account has a live API token |
| TOK-002 | tokens expiring within 7 days |
| SGN-001 | failed sign-ins in the last 24 hours (warning from 20) |

The gateway's configuration (TLS, HSTS, security headers, cookies, HTTPS redirects, key file permissions) is checked by Doctor's security area; the Posture tab links to it and does not repeat those checks. CLI: `security posture` (exit 7 when a check is critical; `--json`). The terminal manager's Security screen lists the checks that are not ok.

## Alerts

The panel looks at the installation every 30 seconds (`crates/admin/src/alerts.rs`) and tells what is wrong by mail and to a webhook. On by default: once mail is set up, every enabled owner is told.

- Sources: the gateway's `/status` (targets) and, every tenth look, `/certificates`; every second look the nodes; the newest backup; the free space of the data directory.
- A finding opens an alert after 3 looks (certificates and backups: 1) and ends it after as many without it. A look that could not learn anything (the gateway does not answer) neither opens nor ends what depends on it. An alert that opened three times in six hours ends only after an hour of quiet.
- At most 20 alerts per kind; the rest are counted in one more.
- Messages: on opening, on turning critical, on ending, and once a day while open; at most one in five minutes per channel. A channel that fails is tried again without repeating the other.
- Ended alerts are kept for 90 days.

| Method and path | Permission | |
|---|---|---|
| `GET /alerts` | read | `open`, `ended` (newest 100), `enabled`, `told` (a channel is set up) |
| `GET /settings/alerts` | settings | the settings, the webhook's host (never its URL), who gets mail now |
| `PUT /settings/alerts` | settings, an owner signed in recently | `enabled`, `recipients` (empty: owners), `muted` (kinds), `webhook` (`format` `json`, `slack`, `discord` or `telegram` with `chat`; `url` write-only, left out: kept; `null`: removed) |
| `POST /settings/alerts/test` | settings, an owner | sends a test on every channel and says what each answered |

The webhook URL is sealed with the panel's key. Requests go to `https://` (or `http://` on this machine), follow no redirect and end after 15 seconds. CLI: `alert list` (exit 7 while a critical one is open).

## Containers and folders

The Containers screen (after Settings: `Tab` or the palette) lists what the
gateway's Docker provider sees; it is empty with a note when the gateway
runs without `--docker`. Listing exposes nothing: route a domain to a
container from the Routes screen (`a`, with the container's address as the
target) or, in the panel, with **Route a domain** on its row. The panel's
**Labels** button writes the `ployrix.gateway.*` labels as Compose and
`docker run` text; nothing is changed on the container (see
`docs/DOCKER.md`).

The panel's document-root fields offer **Browse folders…** when the panel
runs with `--browse-root <dir>` (repeatable, for example `/var/www`): folder
and file names only, no link followed, hidden and secret-looking names
(`.env`, keys, dumps, backups) never shown. The terminal offers the same
picker (`Ctrl-O`) on the same fields: the route form's document root
(static and PHP routes) and the application preset's document root. Links
are listed by name with `(link, not followed)` and cannot be opened or
chosen; the number of hidden entries and a cut-short list are said, as in
the panel. Files the panel picks in the browser (a proxy configuration to
import, a site archive, certificate files) are named in the terminal by
their absolute path on the terminal's machine.
A `--browse-root` must not overlap a place the panel refuses as a document
root (system folders, the panel's data directory, the folder holding the
gateway's token): the panel refuses to start with one, so the picker never
offers a folder that cannot be applied. Keep the token outside the sites'
folder.

A gateway whose routes come from Docker labels (`--docker`) refuses every
apply from the panel; the panel then says so ("the gateway does not take
configuration from the panel: …") rather than reporting a version conflict.
Discovery, the label builder and previews still work.

## Terminal

The terminal is restored on quit, on errors, on a panic, and on SIGTERM,
SIGINT or SIGHUP. After `kill -9` run `reset`. Text from the API (route ids,
errors, audit entries) is shown with control characters removed, so it
cannot move the cursor or change colours.

Every workflow below is in the palette (`:`) and goes through the same
management API as the panel: the terminal builds a request or edits the
document, the API plans or validates it, the differences are previewed, and
only `y` applies them on the version they were read from. A refusal
(permission, validation, a version that moved on) is shown as the API gave
it.

| Workflow | Keys / palette | API |
|---|---|---|
| Route a container without labels: port (its exposed ports), network, domain, `auto`/`www`/`apex`/`none`, HTTPS; then the application preset step for the new route | Containers `a`; *Route a domain to the selected container (no labels)* | `POST /domains/plan` with `target` (`address:port` on the chosen network), then `POST /presets/plan` |
| Docker labels and Compose snippet for a container or a typed service: the panel's fields (hosts, port, path prefix and stripping, TLS, network, compression, browser cache); the API's refusal is shown in the form; the answer (labels, Compose, `docker run`) in a scrollable view, unindented so a selection pastes as it is; closing it returns to the form to change and build again. Nothing is applied | Containers `l` (or anywhere, for a typed service); *Docker labels and Compose snippet for a container* | `POST /containers/labels` |
| Folder picker for server folders (route document root for static and PHP routes, preset document root): lists only what the API returns; links shown, never followed | `Ctrl-O` in such a field; `↑↓`, `Enter` open, `Backspace` up, `c` choose, `Esc` | `GET /browse/roots`, `GET /browse` |
| Topology: listener, host, route, middlewares, upstream, targets with health | Topology screen; *Go to Topology* | `GET /config`, `GET /gateway/status` |
| Live traffic per route (aggregated), with LIVE / POLLING / STALE | Traffic screen | `GET /traffic/stream`, `GET /traffic/routes` |
| Route form: action (`forward`, `static`, `redirect_https`, `redirect` to a fixed `https://` or `http://` URL with its status and whether the query is kept, `respond`), static root, status (the choices follow the action; `respond` offers and accepts no redirect status, since it sends no `Location`), retry attempts and conditions, mirroring (upstream, share), rate limit, WAF mode, response headers; fields the form does not show are kept | Routes `n`, `e` | `POST /config/validate`, `PUT /config` |
| Middleware builder: rate limit, response or request headers, origin redirect, basic auth, address allow-list, compression, response cache, WAF; or remove one. Then the order editor | Routes or Middleware `m`; *Add, change or remove a middleware of the selected route* | basic auth: `POST /config/basic-auth-hash` |
| Advanced editor: the selected route, upstream, route middlewares or the whole document as JSON in `$VISUAL`/`$EDITOR` (`vi` if neither is set) | `E`; *Edit the selected route, upstream or middlewares in $EDITOR*, *Edit the whole configuration in $EDITOR* | `GET /config`, `POST /config/validate`, `PUT /config` |
| Export the configuration to a new file; import one (a document or `{version, document}`) | *Export the configuration to a file*, *Import a configuration file (validated, previewed)* | `GET /config`, `POST /config/validate`, `PUT /config` |
| Upstreams: id, tenant, targets with weights (`address [weight], …`), balancing, health check (path, interval, timeout, `healthy/unhealthy` thresholds), passive health (`on`, `failures/seconds` or `off`) | Upstreams `n`, `e`, `d`; *New upstream*, *Edit the selected upstream*, *Delete the selected upstream* | `POST /config/validate`, `PUT /config` |
| Canary rollout: set a share, promote, abort | Upstreams `c`; *Canary rollout on the selected upstream (set, promote, abort)* | `POST /rollouts/plan` |
| Migration Assistant: nginx, Traefik or Caddy file → converted routes and upstreams, with what was not converted and why | *Migrate from nginx, Traefik or Caddy* | `POST /migrate/plan` |
| Static sites: create, upload a release (`.tar.gz`, `.tgz`, `.tar`, `.zip`), delete a release or an empty site, serve a release | Sites `c`, `u`, `x`, `s`; *Create a static site*, *Upload a site release from an archive*, *Delete the selected site release* | `POST /sites`, `POST /sites/<site>/releases`, `DELETE …` |
| Remote nodes: invite (code and enroll command shown once), remove a node or withdraw an invite, sync | Nodes `i`, `x`, `s`; *Invite a remote gateway node*, *Remove the selected node or withdraw its invite* | `POST /nodes/invites`, `DELETE /nodes/<name>`, `POST /nodes/sync` |

The plans for an imported certificate, a preset, a middleware set, an import
and a rollout answer `refused`: why the account that asks may not apply them,
or `null`.

What stays safe:

- Passwords for basic auth are typed into a masked field, kept out of the
  form's other fields and of every debug output, sent only to
  `/config/basic-auth-hash` (8 to 72 characters), and wiped after; only the
  hash enters the document.
- The editor and export never write secrets the API redacts: basic-auth
  hashes, API key hashes, request header values and the keys in the addresses
  of lists appear as `(redacted)` or are left out, and are put back
  from the running document when the file is read again (a new entry with
  `(redacted)` is refused). The editor's file is created `0600` in a fresh
  `0700` folder under the temporary directory and both are removed after;
  `Ctrl-C` inside the editor does not stop the terminal. An export never
  overwrites a file and is written `0600`.
- Files are read only when named with an absolute path, must be regular
  files (links are refused) and are size-limited: 4 MiB for a configuration,
  256 KiB for a migration source, the panel's archive limit (256 MiB) for a
  site release, whose size is shown before `y`.
- An invite's one-time code is shown once in a view that is wiped when
  closed; it is never logged. The panel only creates invites for a session
  that signed in recently, so a terminal using an API token gets the API's
  refusal ("API tokens cannot do this; sign in"): create the invite in the
  panel or with `ployrix-gateway-admin node invite` there.
- Deleting an upstream that a route, a mirror, a TCP route or a fallback
  still uses is refused with the users' names, before any request.
- The builder knows the common middlewares, address lists among them. The
  others (`cors`, JWT, OIDC, LDAP, quotas, error pages, …) are edited with `E`.

## Domains from the command line

The same domain engine is available to scripts:

```bash
ployrix-gateway domain add example.com --target 10.0.0.5:8080 --agree-tos --dry-run   # notes and changes only
ployrix-gateway domain add example.com --target 10.0.0.5:8080 --agree-tos             # HTTPS, www. leads to it
ployrix-gateway domain add app.example.com --target 3000                              # a program on this machine
ployrix-gateway domain add docs.example.com --target /srv/www/docs                    # the files of a folder
ployrix-gateway domain add old-example.com --redirect-to example.com                  # each page to the same page there
ployrix-gateway domain add api.example.com --upstream app --no-https
```

The name serves as it was typed. For a domain itself (`example.com`,
`example.com.tr`) the name with or without `www.` leads to it with one
redirect, path and query kept, unless DNS has the typed name and not the
other; a name below a domain (`app.example.com`) stands alone. `--canonical
www|apex|none` decides otherwise. `--status 301|302|307|308` is the status of
the redirects.

The first domain with HTTPS brings what is missing: an HTTPS listener on port
443 beside the plain one on port 80, and the `acme` section, for which
`--agree-tos` accepts Let's Encrypt's terms of service (`--email` is the
account's address and may be left out, `--staging` gets certificates for
tests; for real ones afterwards set `acme.directory_url` to
`https://acme-v02.api.letsencrypt.org/directory`, with `config export` and
`config apply` or under Certificates → Managed (ACME) in the panel). A certificate that is already there for a name, from a file or as a
wildcard, is used instead. Each other name gets one of its own, so that a
`www.` that does not lead here yet holds up nothing. HTTPS listeners on
other ports than 443 are taken when there is no listener on 443 and the
plain one is not on 80. The panel's own is not, where nothing else is on it
and the panel's plain address leads to its port, as beside another web
server: visitors of a site do not come there. The domain is refused until
plain HTTP is on port 80, and an import names such sites in its report.

A target is an address as in `upstreams[].targets`, or a port alone for this
machine; several, separated by commas, share the traffic. A folder becomes a
static site with compression: an operator may name one under `/var/www`,
`/srv` or the panel's own folder for sites, only an owner another. An address holds no
user name or password: one that does is refused, and not repeated in the
message. The panel's own upstream is never offered. `--redirect-to <url>`
sends the domain to another website (`redirect_to` in the API), each page to
the same page there, path and query kept. `--keep none` (`keep` in the API)
leads all of them to its first page, and `--keep query` does with what follows
a `?`. The URL of one page (`https://example.com/moved`) is where all of them
lead. The host may be written like a domain (`Çiçek.example`).

A redirect that would bring its visitors back to an address they came from is
refused. The plan follows the URL as the gateway would answer it: scheme, host
and port, the closest route, and one redirect after the other. What it cannot
be certain of is not refused: a path expression, a condition on a header, and a
name that only a route for every host (`*`) would take. To lead a domain to its
own `www.` name at another server, add `--canonical none`.

The gateway looks at a folder before a site is made of it (`POST /folder` of
its admin API). The plan says when it is missing, when the gateway's account
cannot open it, and when it has no start page or only an `index.php`, which
takes `app setup`. Folders in use that cannot be opened are listed by
`ployrix-gateway status`.

A domain that is there already can be planned again, with another target or
other settings. Its routes keep what was set on them since (sign-in, address
lists, cache, headers, the disabled ones included), and an upstream the domain
brought is removed once nothing uses it. What cannot go with the new target (a
cache, retries or a mirror, on a site that becomes a redirect) is taken off and
named; a site that the WAF or API authentication protects is refused instead:
take that off first. A route of your own for some of its paths (`/api`) stays
as it is, and the notes name it. Where the site would come to answer on a
listener without that route, the plan is refused, as the path would be the
site's there. That is also so where only a redirect was before: a site that
gives up HTTPS answers on port 80, so put the route for `/api` there first.
Without `--canonical` a site keeps the main name it was set up with, whichever
of its two names you type.

It also stays where it is served. The listeners of the route that serves it
say where that is; those of its redirects do not. Port 80 and port 443 of an
address belong together: a site on the one gets HTTPS on the other, where a
listener is added if there is none, and goes back with `--no-https`. A site
that you left on another port goes to the one listener of the other kind at
the same address, and is not put on port 80 or 443, also where nothing listens
on the other of the two. (In a container with the ports 8080 and 443, a site
that was added with `--no-https` has to be put on the HTTPS listener by hand;
with 8080 and 8443 it goes there by itself.) An HTTPS listener for every
address (`0.0.0.0`, `[::]`) is taken beside plain HTTP at a single one only
for a site that is kept from nobody: whoever comes to a plain HTTP listener
can come to it, it is not at private addresses alone, and you did not take it
off HTTPS by hand. Where there is no such listener, or more than one, the plan
is refused and says what is missing: add it, or put the route by hand on the
listener you mean.

The redirects of the site stay on the listeners they have, and where the site
was by plain HTTP, the one to HTTPS takes its place. Host names that you added
to one of these routes stay where they are, by a route of their own
(`domain-shop-example-more`) if that one goes to other listeners. This route
goes along when the site gets another target or tenant, unless you changed one
of the two since or the site is not open to everyone who comes to its
listeners. The notes say so either way. They also name each listener that is
added, each that a route of the site comes to, and each on which one of its
names has no route any more. A host belongs to one tenant alone: if a route of
another tenant has one of the names, the plan is refused and names that route.

The server plans and validates; the change is applied with the planned version
as `base` (exit 4 when someone applied another version first). `POST
/domains/plan` also answers `names`, `warnings` (names without an address in
DNS, also for a site without HTTPS; with HTTPS also an address that Let's
Encrypt cannot reach, and certificates that are over; and what the site's folder
lacks), `url` (where the site is visited, with the port where that is not 443 or
80) and `local_only` (`true` when only this machine's own address listens for
it), and refuses at once what the account may not apply. Running the same
command again changes nothing.

`domain remove` takes away what `domain add` or a wizard made:

```bash
ployrix-gateway domain remove example.com --dry-run    # what goes, and what stays
ployrix-gateway domain remove example.com --yes        # without asking
```

The site's routes go, its automatic certificates, and the upstream that came
with it once nothing else leads there. When that was the last certificate,
the listener for HTTPS goes too: it needs one. A route that also serves
another name keeps that name. Routes, upstreams and certificates that you made
yourself stay and are named, and no file of a site is deleted. The command
shows all this and asks; in a script it needs `--yes` or `--dry-run` (exit 2
without). At the end it names the `config rollback` that brings the site back.

Where a route for the wildcard above the name (`*.example.com`) or for every host
(`*`) is left, it answers for the name from then on. The command names it, and
before all else when the site asked something of its visitors, such as an address
list or a password: that goes with the site. A route of its own that answers
`404` keeps such a name closed.

The same for applications and certificates. What `domain add example.com` made
is called `domain-example-com`, the route and the certificate; `route list` and
`certificate list` have all the names.

```bash
ployrix-gateway app setup domain-example-com wordpress --root /var/www/wp --fpm unix:/run/php/php-fpm.sock
ployrix-gateway app setup domain-example-com spa --root /srv/app/dist --dry-run
ployrix-gateway app setup api node --upstream api
ployrix-gateway certificate list           # source, state, days left, problems
ployrix-gateway certificate renew domain-example-com
ployrix-gateway certificate import shop --cert shop.crt --key shop.key --hosts shop.example,www.shop.example
ployrix-gateway certificate prune          # imported pairs nothing uses, 24 h old or more
ployrix-gateway container list             # what the Docker provider sees
```

`certificate import` sends the pair to the gateway, which checks it (key
match, validity, the requested hosts) before writing anything; the
certificate entry is then applied with its version, like `domain add`.
`--dry-run` stops after the check and the plan (the stored pair waits unused
and is removed after 24 hours). Both files are read whole, at most 64 KiB;
the key is never printed. Exit 3 when the gateway refuses the pair.

Static sites from a terminal or CI (the panel started with `--sites-dir`):

```bash
ployrix-gateway site upload docs dist.tar.gz          # a new release; nothing is served yet
ployrix-gateway site list                             # releases and which one is served
ployrix-gateway site serve docs 20261216-064438-7766 docs-route --dry-run
ployrix-gateway site serve docs 20261216-064438-7766 docs-route
ployrix-gateway site delete docs 20261201-101500-0001 --yes   # a release nothing serves
```

`site serve` sets the route's action to a static root at that release and
applies it as a new version, so `config rollback` undoes it. A route that led
to an application or a PHP site serves the release instead: only an
application can have retries, a mirror and a response cache, so they are taken
off the route, and the command names them. One that was static keeps its index
files, fallback and `Cache-Control`. What protects the route stays. The WAF
and API authentication cannot stand before files, so a route with one of them
is refused (exit 3), and so is a route that only redirects its visitors:
nobody would get the files. The other name of a domain (`www.example.com`) has
the site's files behind its redirect. Its route gets the new release too, and
the command names it: a release that a route names is not deleted (exit 4), nor
is its site. `app setup` takes that route along in the same way. Uploads
go through the same checks as in the panel: at most 256 MiB, no links, devices
or paths outside the archive, hidden files left out, nothing executable.

