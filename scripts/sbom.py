#!/usr/bin/env python3
"""CycloneDX 1.5 SBOM (JSON) for one release binary of Ployrix Gateway.

    scripts/sbom.py --package ployrix-gateway --target x86_64-unknown-linux-musl \
        [--features docker] [--npm apps/gateway-admin] --version 0.1.0 \
        --name ployrix-gateway-linux-x86_64 --out FILE

Components are the crates the binary is built from: `cargo tree` for that
package, target and feature set, normal dependencies only (no build or dev
dependencies; nothing is compiled), with the checksum Cargo.lock pins and the
licence and repository Cargo reports. With --npm, the production packages of
the panel bundle embedded in the admin binary are added: the packages its
source imports and their dependencies (from `pnpm list`, which needs the
panel's node_modules). Standard library only; output is
sorted so the same inputs give the same file.
"""
import argparse
import json
import subprocess
import sys
import tomllib
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent


def run(cmd, cwd):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if p.returncode != 0:
        sys.exit(f"sbom: {' '.join(cmd)} failed:\n{p.stderr.strip()}")
    return p.stdout


def crates(package, target, features):
    cmd = ["cargo", "tree", "--locked", "-p", package, "--target", target,
           "-e", "normal", "--prefix", "none", "--no-dedupe",
           "--format", "{p}\t{l}\t{r}"]
    if features:
        cmd += ["--features", features]
    seen = {}
    for line in run(cmd, HERE).splitlines():
        line = line.replace(" (*)", "").strip()
        if not line:
            continue
        spec, lic, repo = (line.split("\t") + ["", ""])[:3]
        parts = spec.split(" ")
        name, version = parts[0], parts[1].lstrip("v")
        local = len(parts) > 2 and parts[2].startswith("(/")
        seen[(name, version)] = (lic.strip(), repo.strip(), local)
    return seen


def lock_checksums():
    lock = tomllib.loads((HERE / "Cargo.lock").read_text())
    return {(p["name"], p["version"]): p.get("checksum") for p in lock["package"]}


def imported(src):
    """Bare package names the panel's source imports (JS, TS, Svelte, CSS):
    what the bundler can put into the binary. Everything in the panel is a
    dev dependency (the bundle is compiled), so `--prod` would list none."""
    import re
    pat = re.compile(r"""(?:from\s+|import\s*\(?\s*|@import\s+|@plugin\s+)['"]([^'"./][^'"]*)['"]""")
    names = set()
    for f in src.rglob("*"):
        if f.suffix not in (".ts", ".js", ".svelte", ".css") or not f.is_file():
            continue
        # Tests and type declarations never reach the bundle.
        if f.name.endswith((".d.ts", ".test.ts", ".spec.ts", ".test.js")) or "test" in f.parent.name:
            continue
        for spec in pat.findall(f.read_text(errors="replace")):
            parts = spec.split("/")
            names.add("/".join(parts[:2]) if spec.startswith("@") else parts[0])
    return names


def npm(dir_):
    root_dir = HERE / dir_
    wanted = imported(root_dir / "src")
    out = run(["pnpm", "list", "--depth", "Infinity", "--json"], root_dir)
    found = {}

    def walk(deps, take):
        for name, d in (deps or {}).items():
            v = d.get("version")
            inside = take or name in wanted
            if inside and v and not v.startswith(("link:", "file:")):
                found[(name, v)] = d.get("resolved", "")
            if inside:
                walk(d.get("dependencies"), True)

    for root in json.loads(out):
        walk(root.get("dependencies"), False)
        walk(root.get("devDependencies"), False)
    return found


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--package", required=True)
    a.add_argument("--target", required=True)
    a.add_argument("--features", default="")
    a.add_argument("--npm")
    a.add_argument("--version", required=True)
    a.add_argument("--name", required=True)
    a.add_argument("--out", required=True)
    o = a.parse_args()

    sums = lock_checksums()
    comps = []
    for (name, version), (lic, repo, local) in sorted(crates(o.package, o.target, o.features).items()):
        if name == o.package:
            continue
        c = {"type": "library", "bom-ref": f"pkg:cargo/{name}@{version}", "name": name,
             "version": version, "purl": f"pkg:cargo/{name}@{version}"}
        if lic:
            c["licenses"] = [{"expression": lic.replace("/", " OR ")}]
        h = sums.get((name, version))
        if h:
            c["hashes"] = [{"alg": "SHA-256", "content": h}]
        if repo:
            c["externalReferences"] = [{"type": "vcs", "url": repo}]
        if local:
            c["properties"] = [{"name": "ployrix:source", "value": "workspace"}]
        comps.append(c)
    if o.npm:
        for (name, version), resolved in sorted(npm(o.npm).items()):
            c = {"type": "library", "bom-ref": f"pkg:npm/{name}@{version}", "name": name,
                 "version": version, "purl": f"pkg:npm/{name.replace('@', '%40')}@{version}",
                 "properties": [{"name": "ployrix:embedded", "value": "admin panel bundle"}]}
            if resolved:
                c["externalReferences"] = [{"type": "distribution", "url": resolved}]
            comps.append(c)

    # A deterministic serial: the same inputs give the same document.
    seed = json.dumps([o.name, o.version, o.target, o.features, comps], sort_keys=True)
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, seed)}", "version": 1,
        "metadata": {
            "component": {"type": "application", "bom-ref": o.name, "name": o.name,
                          "version": o.version,
                          "properties": [{"name": "ployrix:target", "value": o.target},
                                         {"name": "ployrix:features", "value": o.features or "default"}]},
            "tools": {"components": [{"type": "application", "name": "ployrix-gateway scripts/sbom.py"}]},
        },
        "components": comps,
    }
    Path(o.out).write_text(json.dumps(bom, indent=1, sort_keys=True) + "\n")


if __name__ == "__main__":
    main()
