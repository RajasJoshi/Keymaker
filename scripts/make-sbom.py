#!/usr/bin/env python3
"""Write an SPDX 2.3 JSON SBOM for a Keymaker package (docs/GATEWAY.md §13.1,
docs/RELEASE.md): a .deb, or the Arch Linux .pkg.tar.zst.

Run on the machine that built the package, so the versions recorded are the
ones it was compiled and linked against:

  scripts/make-sbom.py build/release/teton-gateway_0.2.0~debian13_arm64.deb > sbom.spdx.json
  scripts/make-sbom.py packaging/arch/keymaker-0.2.0-1-x86_64.pkg.tar.zst > sbom.spdx.json

Records: the package itself (with its SHA-256); every runtime dependency from
its control file (DEPENDS_ON, version as installed on the build host when
present); optional ones (Debian Recommends, Arch optdepends:
OPTIONAL_DEPENDENCY_OF); and, for compiled packages (not architecture "all"),
the build-time libraries whose code is compiled in (headers or static code:
nlohmann-json, and the -dev packages of the linked libraries).
Standard library only; dpkg-deb and dpkg-query (Debian) or bsdtar and pacman
(Arch) must be available.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import re
import subprocess
import sys
import uuid
from pathlib import Path

# Development packages each binary package was compiled against (statically
# used headers, plus the libraries behind its shared-library Depends).
BUILD_INPUTS = {
    "teton-gateway": ["nlohmann-json3-dev", "libssl-dev", "libglib2.0-dev", "libnm-dev", "libsystemd-dev"],
    "keymaker": ["nlohmann-json3-dev", "libssl-dev", "libglib2.0-dev"],
}
BUILD_INPUTS_ARCH = {"keymaker": ["nlohmann-json", "openssl", "glib2"]}


def run(*cmd: str) -> str:
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout.strip()


def installed_version(pkg: str, arch_linux: bool = False) -> str | None:
    try:
        if arch_linux:
            return run("pacman", "-Q", pkg).split()[1]
        v = run("dpkg-query", "-W", "-f=${Version}", pkg)
    except (subprocess.CalledProcessError, IndexError, FileNotFoundError):
        return None
    return v or None


def deb_names(field_value: str) -> list[str]:
    names = [re.split(r"[ (]", alt.strip())[0] for alt in field_value.split(",") if alt.strip()]
    return [n.split("|")[0].strip() for n in names]


def deb_info(path: Path) -> tuple[str, str, str, list[str], list[str]]:
    field = lambda f: run("dpkg-deb", "-f", str(path), f)  # noqa: E731
    return (field("Package"), field("Version"), field("Architecture"), deb_names(field("Depends")),
            deb_names(field("Recommends")))


def pacman_info(path: Path) -> tuple[str, str, str, list[str], list[str]]:
    info: dict[str, list[str]] = {}
    for line in run("bsdtar", "-xOf", str(path), ".PKGINFO").splitlines():
        if " = " in line and not line.startswith("#"):
            key, value = line.split(" = ", 1)
            info.setdefault(key, []).append(value)
    depends = [re.split(r"[<>=:]", d)[0] for d in info.get("depend", [])]
    optional = [re.split(r"[<>=:]", d)[0].strip() for d in info.get("optdepend", [])]
    return info["pkgname"][0], info["pkgver"][0], info["arch"][0], depends, optional


def spdx_id(name: str) -> str:
    return "SPDXRef-Package-" + re.sub(r"[^A-Za-z0-9.-]", "-", name)


def package(name: str, version: str | None, comment: str, purl_type: str = "deb") -> dict:
    return {
        "SPDXID": spdx_id(name),
        "name": name,
        "versionInfo": version or "NOASSERTION",
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
        "supplier": "NOASSERTION",
        "comment": comment,
        "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                          "referenceLocator": f"pkg:{purl_type}/{name}" + (f"@{version}" if version else "")}],
    }


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    deb = Path(sys.argv[1])
    arch_linux = deb.name.endswith(".pkg.tar.zst")
    name, version, arch, depends, optional = pacman_info(deb) if arch_linux else deb_info(deb)
    purl = "alpm/arch" if arch_linux else "deb"
    inputs = BUILD_INPUTS_ARCH if arch_linux else BUILD_INPUTS

    main_pkg = package(name, version, f"Built package, architecture {arch}.", purl)
    main_pkg["checksums"] = [{"algorithm": "SHA256", "checksumValue": hashlib.sha256(deb.read_bytes()).hexdigest()}]
    main_pkg["licenseDeclared"] = "Apache-2.0"
    main_pkg["packageFileName"] = deb.name

    packages = [main_pkg]
    relationships = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                      "relatedSpdxElement": main_pkg["SPDXID"]}]
    for d in sorted(set(depends)):
        packages.append(package(d, installed_version(d, arch_linux), "Runtime dependency (Depends).", purl))
        relationships.append({"spdxElementId": main_pkg["SPDXID"], "relationshipType": "DEPENDS_ON",
                              "relatedSpdxElement": spdx_id(d)})
    # Recommends (Debian) / optdepends (Arch): installed by default with apt, chosen with pacman.
    for d in sorted(set(optional) - set(depends)):
        packages.append(package(d, installed_version(d, arch_linux), "Optional dependency (Recommends / optdepends).",
                                purl))
        relationships.append({"spdxElementId": spdx_id(d), "relationshipType": "OPTIONAL_DEPENDENCY_OF",
                              "relatedSpdxElement": main_pkg["SPDXID"]})
    for b in (inputs.get(name, []) if arch not in ("all", "any") else []):
        packages.append(package(b, installed_version(b, arch_linux), "Build input (headers / compiled-in code).", purl))
        relationships.append({"spdxElementId": spdx_id(b), "relationshipType": "BUILD_DEPENDENCY_OF",
                              "relatedSpdxElement": main_pkg["SPDXID"]})

    doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{name}_{version}_{arch}",
        "documentNamespace": f"https://example.com/keymaker/spdx/{name}-{version}-{arch}-{uuid.uuid4()}",
        "creationInfo": {
            "created": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "creators": ["Tool: keymaker scripts/make-sbom.py"],
        },
        "packages": packages,
        "relationships": relationships,
    }
    json.dump(doc, sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
