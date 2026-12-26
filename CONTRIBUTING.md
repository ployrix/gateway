# Contributing

Thanks for helping. Bug reports, documentation fixes and pull requests are
welcome. For anything larger than a fix, open an issue first so the approach
can be agreed (design decisions are recorded in `docs/adr/`).

## Build and test
You need a stable Rust toolchain (`rust-version` is in `Cargo.toml`, edition
2024) and, for the admin panel, Node.js 24 with pnpm 10. CI and the release
build use one Rust version, the one of the image pinned in
`Dockerfile.source` (`RUST_IMAGE`); to move to a newer one, change it there
and in the workflows together (`scripts/check-workflows.sh` fails when they
differ).

```bash
cargo build --workspace --locked
cargo test --workspace --locked                 # default features
cargo test --workspace --all-features --locked  # also http3, otel, kubernetes, ... (long)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo deny check                                # advisories, licences, sources

cd apps/gateway-admin                           # the admin panel (Svelte 5)
pnpm install --frozen-lockfile
pnpm lint && pnpm typecheck && pnpm test && pnpm build
```

Build the panel (`pnpm build`) before `cargo build -p ployrix-gateway-admin`
if you want it embedded in the binary; without it the admin API works and `/`
says so. Some tests need Docker or a Kubernetes cluster and are ignored or
gated; the scripts in `scripts/` (`k8s-e2e.sh`, `swarm-e2e.sh`,
`systemd-test.sh`, `wp-cache-e2e.sh`, `installer-e2e.sh`) run them, and
`scripts/fuzz.sh` runs the fuzz targets (every `[[bin]]` of
`fuzz/Cargo.toml`; it fails when a target crashed or left an input under
`fuzz/artifacts`; `FUZZ_DIR` and `FUZZ_CARGO` point it at another fuzz
folder or cargo, which its own test uses). `docs/BENCHMARKS.md` explains the
benchmark method.

The release and CI tooling has its own checks, which need only bash, git
and openssl:

```bash
scripts/check-workflows.sh        # actions by commit id, images by digest, one Rust version, the signing job's rules
scripts/test-check-workflows.sh   # ...and that each of those rules is really enforced
scripts/test-check-release-ref.sh # a release commit must be on the default branch
scripts/test-release-kind.sh      # which version becomes the latest release and the image's `latest`
scripts/test-verify-release.sh    # what verify-release.sh accepts and refuses
scripts/test-fuzz-script.sh       # fuzz.sh's exit status and target list
```

A workflow change that adds an action names it by full commit id with the
version in a comment (`uses: owner/action@<40 hex> # vX.Y.Z`); a container
image by digest. Secrets are scanned for on every pull request
(`.github/gitleaks.toml` holds the rules; a key made for a test is added
there by file name, with the reason).

## Pull requests
- Keep a change focused, with tests that fail without it. Security-relevant
  changes (parsing, TLS, authentication, caching keys) need a test for the
  hostile case, not only the happy path.
- `unsafe` is forbidden in every crate; no `unwrap` outside tests; no `todo!`.
- Dependencies are declared without default features in the workspace
  `Cargo.toml`: binary size is a goal, so say what a new dependency costs
  (release size before and after) and put heavy ones behind a cargo feature.
- Update the docs and `docs/CHANGELOG.md` (under "Unreleased" at the top; add that section when the top one is a version) for user-visible
  changes. Do not record numbers you did not measure.
- Every commit needs a sign-off: `git commit -s` adds
  `Signed-off-by: Your Name <you@example.com>`, which certifies the
  [Developer Certificate of Origin](https://developercertificate.org/). There is
  no CLA. Contributions are licensed under Apache-2.0 (see [LICENSE](LICENSE)).

## Releases
A release is made by pushing a tag `vX.Y.Z[-pre]` (for example
`v0.1.0-beta.1` or `v0.1.0`) on a commit of the default branch
(`.github/workflows/release.yml`). The workflow builds and assembles
the files in jobs that have no secret, signs the manifest in one job
(`sign`) that runs only the repository's own scripts, then publishes. Locally
the same two steps are `scripts/release.sh --assemble-only` and
`scripts/release.sh --sign-only` (`--help` on the script). The manifest
records the time of signing as `released`; set `SOURCE_DATE_EPOCH` to fix
it for a reproducible test.

The newest final version (`vX.Y.Z`) is published as the latest GitHub
release, and as long as there is none the newest beta (`vX.Y.Z-beta.N`),
the title still saying which it is. An older final version (a fix for an
older line) does not take its place. Every other tag (a beta once there is
a final version, `-rc.N`, `-alpha`, `-dev`, any other suffix) is published
as a pre-release with `--latest=false`. `scripts/release-kind.sh` decides,
also about the image's tags `latest` and `X.Y`, which a job that is run
again never moves back; `scripts/check-workflows.sh` sees to it that the
workflow asks it. The one-line installer
(`releases/latest/download/install.sh`) and the update check of installed
gateways read `releases/latest/`, which never resolves to a pre-release.
Versions are compared as SemVer orders them, so a gateway on
`0.1.0-beta.1` is offered `0.1.0-beta.2` and later `0.1.0`.

The workflow relies on repository settings that only a maintainer with
admin rights can make. They are part of the release's security, not
optional:

1. **Environment `release`** (Settings → Environments): add required
   reviewers (at least one maintainer; turn on "Prevent self-review" when
   there are two or more), and under "Deployment branches and tags" allow
   only the tag pattern `v*`. Without reviewers the `sign` job starts
   unattended.
2. **The signing key is an environment secret**: `GATEWAY_RELEASE_SIGNING_KEY`
   (the Ed25519 private key, PEM) belongs to the `release` environment
   only. Delete any repository- or organisation-level secret of that name:
   a repository secret can be read by every workflow of the repository.
3. **Repository variable `GATEWAY_RELEASE_PUBLIC_KEY`**: the base64 public
   key that installers pin. The build compiles it in, and signing is
   refused when the secret key does not belong to it.
4. **Tag ruleset** (Settings → Rules → Rulesets, target tags `v*`): restrict
   creation, update and deletion to maintainers, so that a contributor with
   write access cannot start a release or move a released tag.
5. **Branch ruleset for the default branch**: pull request with review
   required, status checks required (CI and Security), no force pushes; and
   code-owner review for `.github/` and `scripts/` (`.github/CODEOWNERS`;
   create the team it names first) so that the release workflow itself
   changes only with a maintainer's review.
6. **Actions settings**: workflow permissions "Read repository contents"
   (each job asks for what it needs), "Allow GitHub Actions to create and
   approve pull requests" off, and private vulnerability reporting on
   (Settings → Code security), which [SECURITY.md](SECURITY.md) points
   reporters to.
7. **Container package** (after the first release): the workflow pushes
   `ghcr.io/ployrix/gateway`, which GitHub creates as a private package.
   Make it public (the package's settings → "Change visibility"), and check
   that the organisation's package policy (Settings → Packages) allows
   public packages; otherwise `docker pull` and `deploy/docker/compose.yaml`
   fail for users with an authentication error.

The workflow checks what it can by itself: the tag must equal the
workspace version, its commit must be in the default branch's history
(checked again inside `sign` before the key is used), and
`scripts/check-workflows.sh` in CI refuses a change that would let another
job read the key, run a build tool in `sign`, or publish without it.

Those checks guard against mistakes only, such as a tag put on a feature
branch. They do not protect the signing key: a tag push runs the workflow
file of the tagged commit, so someone who could push a `v*` tag on a commit
of their own would also choose the workflow that runs, without the
ancestry check or with any other step. The controls that protect the key
are the settings above, which no commit can change: the `release`
environment's required reviewers (item 1; a person approves each run that
asks for the secret), its deployment rule that admits only `v*` tags
(item 1), and the `v*` tag ruleset (item 4; only maintainers create such a
tag). A release is only as well protected as those three are set.
Keep the private key offline apart from that one secret; never test with
it (the scripts' tests make throwaway keys).

## Documentation and translations
The guide is a [Starlight](https://starlight.astro.build/) site in `website/`
(English at the root, Turkish as the first translation). To preview it:

```bash
cd website
pnpm install --frozen-lockfile
pnpm dev      # http://localhost:4321
pnpm build    # must finish with no errors and no broken internal links
```

Set `ASTRO_TELEMETRY_DISABLED=1` to keep Astro's telemetry off (the scripts do).
Commands, flags, config keys, defaults, ports and paths in the guide must match
the code or `docs/`. To add or improve a language, follow
[Translating the documentation](website/src/content/docs/develop/translating.md):
you can translate one page at a time, and pages without a translation fall back
to English.

## Conduct and security
Be kind: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md). Report vulnerabilities
privately: [SECURITY.md](SECURITY.md).
