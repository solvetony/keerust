"""Collect notices from the locked Linux desktop dependency graph."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]
TARGET = "x86_64-unknown-linux-gnu"
NOTICES = ROOT / "licenses/DEPENDENCIES.txt"
INTRO = """KeeRust Linux desktop dependency notices

This inventory includes build dependencies. The license expressions
are from the locked manifests. Alternative license texts are retained.
DioxusLabs crates without packaged license files use the Apache-2.0
option, reproduced in assets/licenses/Apache-2.0.
crc-catalog 2.5.0 also uses that option; its release archive omits the
LICENSES directory from the corresponding upstream revision.

SQLite is bundled through libsqlite3-sys. SQLite itself is in the public
domain (https://sqlite.org/copyright.html). The Rust bindings have their
own license. The SQLCipher feature is disabled.

GTK 3, GdkPixbuf, GLib/GIO and the desktop portal are supplied by the
host. The optional NVIDIA driver is also supplied by the host. The
KeeRust CUDA kernel source and its generated PTX are included. No CUDA
toolkit or NVIDIA driver is distributed here.

Package inventory and references to the texts below
"""


def collect():
    metadata = json.loads(subprocess.check_output([
        "cargo", "metadata", "--locked", "--offline", "--features", "desktop",
        "--format-version", "1", "--filter-platform", TARGET
    ], cwd=ROOT))
    checksums = {(p["name"], p["version"]): p["checksum"]
                 for p in tomllib.loads((ROOT / "Cargo.lock").read_text())["package"]
                 if "checksum" in p}
    texts, archives = {}, []
    lines = [INTRO]
    for package in metadata["packages"]:
        if not package["source"]:
            continue
        name, version = package["name"], package["version"]
        directory = Path(package["manifest_path"]).parent
        archive = directory.parents[2] / "cache" / directory.parent.name / (directory.name + ".crate")
        if hashlib.sha256(archive.read_bytes()).hexdigest() != checksums[name, version]:
            raise ValueError(f"Checksum mismatch for {archive.name}")
        archives.append(archive)
        lines.append(f"{name} {version} - {package['license']}")
        lines.append(f"  https://crates.io/crates/{name}/{version}")
        files = sorted(p for p in directory.rglob("*") if p.is_file() and
                       p.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "NOTICE",
                                                  "COPYRIGHT", "UNLICENSE")))
        if not files:
            repo = (package["repository"] or "").lower()
            crc = (name, version, repo) == (
                "crc-catalog", "2.5.0", "https://github.com/akhilles/crc-catalog.git"
            )
            if "Apache-2.0" not in package["license"] or not (repo.startswith("https://github.com/dioxuslabs/") or crc):
                raise ValueError(f"Review missing license for {name}")
            lines.append("  See assets/licenses/Apache-2.0")
            if crc:
                lines.append("  https://github.com/akhilles/crc-catalog/blob/ed4ad631f22b05055c21a3a4127eb7cf6d75bb62/LICENSES/Apache-2.0.txt")
        for file in files:
            text = "\n".join(line.rstrip() for line in file.read_text().split("\n"))
            number = texts.setdefault(text, len(texts) + 1)
            lines.append(f"  {file.relative_to(directory)} [{number}]")
    for text, number in texts.items():
        lines.append(f"\n==== [{number}] ====\n{text}")
    return "\n".join(lines) + "\n", archives


if __name__ == "__main__":
    notices, archives = collect()
    if sys.argv[1:] == ["--write"]:
        NOTICES.write_text(notices)
    elif NOTICES.read_text() != notices:
        raise SystemExit("Stale dependency notices. Run python3 scripts/licenses.py --write")
    if len(sys.argv) == 3 and sys.argv[1] == "--source":
        dest = Path(sys.argv[2])
        dest.mkdir(exist_ok=True)
        with tarfile.open(dest / "keerust-source.tar.gz", "w:gz", compresslevel=1) as tar:
            for item in ["AGENTS.md", "COPYING", "LICENSE.GPL-2", "LICENSE.GPL-3", "Cargo.toml", "Cargo.lock", "build.sh",
                         "README.md", "CONTRIBUTING.md", "DEVELOPMENT.md", "KDBX_4_1_VS_RQDBX_1_0.md", "SECURITY_UX_REVIEW.md",
                         "build.rs", "src", "assets", "licenses", "scripts", "examples", "tests", "integrations"]:
                tar.add(ROOT / item, f"keerust/{item}")
            for archive in archives:
                tar.add(archive, f"keerust/crates/{archive.name}")
    print(f"Verified notices for {len(archives)} locked dependencies")
