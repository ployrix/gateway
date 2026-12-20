# Governance

Ployrix Gateway has a single maintainer today (the Ployrix project owner), who
decides what is merged and what is released. That will change if the project
gains regular contributors.

- The gateway is free software under Apache-2.0 and stays free: there is no paid tier, no open-core split and no relicensing plan.
- Anyone may open an issue or a pull request ([CONTRIBUTING.md](CONTRIBUTING.md)).
- The maintainer reviews every pull request; a change that alters the
  configuration format, the admin API, the security model or the license needs
  an ADR in `docs/adr/` first.
- Releases follow semantic versioning and are cut by the maintainer by pushing
  a `vX.Y.Z[-pre]` tag; CI builds and publishes them.
- A contributor who has had several non-trivial changes merged may be invited
  as a committer. The maintainer may add or remove committers.
- Security reports are handled privately, see [SECURITY.md](SECURITY.md).
