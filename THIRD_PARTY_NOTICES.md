# Third-Party Notices

Ployrix Gateway binaries and the embedded admin panel include third-party Rust
crates and npm packages under permissive open-source licenses. For the Rust
crates these are the licences `deny.toml` allows, checked automatically by
`cargo deny --all-features check`: Apache-2.0, Apache-2.0 WITH LLVM-exception,
MIT, BSD-2-Clause, BSD-3-Clause, ISC, Zlib, 0BSD, BSL-1.0, Unicode-3.0,
Unlicense and CDLA-Permissive-2.0, and MPL-2.0 for the crates listed below
only. The panel also embeds two fonts under the SIL Open Font License 1.1
(see "Admin Panel").

## Data and Root Certificates

| Component | License | Notes |
|---|---|---|
| `webpki-roots` | CDLA-Permissive-2.0 | Mozilla's CA certificate bundle compiled into `ployrix-gateway-admin` and `ployrix-gateway-doctor` for outbound TLS verification (`https://crates.io/crates/webpki-roots`). |
| Alpine CA bundle (`ca-certificates.crt`) | MPL-2.0 / Mozilla Root Store Policy | Copied unmodified into the `FROM scratch` container image (`/etc/ssl/certs/ca-certificates.crt`) for ACME and outbound HTTPS. |
| DB-IP Country Lite (optional runtime download) | CC BY 4.0 | Not bundled or distributed with Ployrix Gateway. When an operator enables automatic GeoIP updates in `ployrix-gateway-admin`, attribution to [DB-IP](https://db-ip.com) is shown in the panel as required by CC BY 4.0. |

## MPL-2.0 Crates (admin panel passkeys)

`ployrix-gateway-admin` links these crates unmodified; they are licensed under the Mozilla Public License 2.0 (a file-level copyleft: their source files stay under MPL-2.0, and their source is available from the links below). The data plane binary `ployrix-gateway` does not link them.

| Crate | Version | Source |
|---|---|---|
| `webauthn-rs` | 0.6.3 | https://crates.io/crates/webauthn-rs |
| `webauthn-rs-core` | 0.6.3 | https://crates.io/crates/webauthn-rs-core |
| `webauthn-rs-proto` | 0.6.3 | https://crates.io/crates/webauthn-rs-proto |
| `webauthn-attestation-ca` | 0.6.3 | https://crates.io/crates/webauthn-attestation-ca |
| `crypto-glue` | 0.2.3 | https://crates.io/crates/crypto-glue |

## Optional WAF Container (`deploy/waf/`)

Ployrix Gateway does not link a WAF engine into its binaries. Operators who
choose to build and run the optional companion WAF container
(`deploy/waf/build-image.sh`) build on top of:

- **Coraza + Caddy + OWASP Core Rule Set 4.25.2** (`ghcr.io/coreruleset/coraza-crs`), licensed under Apache-2.0.
- **OWASP CRS `wordpress-rule-exclusions-plugin` v1.2.0**, licensed under Apache-2.0 (license and SHA-256 provenance included in `deploy/waf/image/plugins/` in standalone distributions).

## Admin Panel (`apps/gateway-admin`)

The embedded web admin panel bundles Svelte 5 (MIT) and Lucide icon geometry
(ISC), and embeds these fonts unmodified:

| Font | License | Source |
|---|---|---|
| Geist (variable, latin and latin-ext) | OFL-1.1 | https://github.com/vercel/geist-font, through `@fontsource-variable/geist` 5.3.0 |
| Geist Mono (variable, latin and latin-ext) | OFL-1.1 | https://github.com/vercel/geist-font, through `@fontsource-variable/geist-mono` 5.3.0 |

The full licence text with the copyright notice is in
[LICENSES/OFL-1.1.txt](LICENSES/OFL-1.1.txt). Exact bundled npm packages and licenses are emitted to
`apps/gateway-admin/build-meta/bundled-packages.json` during each production
build.
