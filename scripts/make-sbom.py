#!/usr/bin/env python3
"""Write an SPDX 3.0.1 SBOM (JSON-LD) for a Keymaker package (docs/COMPUTE.md
§13.1, docs/RELEASE.md): a .deb, or the Arch Linux .pkg.tar.zst.

Run on the machine that built the package, so the versions recorded are the
ones it was compiled and linked against:

  scripts/make-sbom.py build/release/teton-compute_0.2.0~debian13_arm64.deb > sbom.spdx.json
  scripts/make-sbom.py packaging/arch/keymaker-0.2.0-1-x86_64.pkg.tar.zst > sbom.spdx.json

Records, as an SpdxDocument holding one software_Sbom (type "build"): the
package itself (SHA-256, declared licence Apache-2.0); every runtime dependency
from its control file (dependsOn, scope runtime; version as installed on the
build host when present); optional ones (Debian Recommends, Arch optdepends:
hasOptionalDependency); and, for compiled packages (not architecture "all"),
the build-time libraries whose code is compiled in (dependsOn, scope build:
nlohmann-json, and the -dev packages of the linked libraries). Every package
carries its package URL.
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
    "teton-compute": ["nlohmann-json3-dev", "libssl-dev", "libglib2.0-dev", "libnm-dev", "libsystemd-dev"],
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


class Graph:
    """SPDX 3.0.1 elements (JSON-LD), all sharing one CreationInfo."""

    def __init__(self, namespace: str) -> None:
        self.ns = namespace
        self.elements: list[dict] = []
        self.count = 0

    def iri(self, kind: str, name: str = "") -> str:
        return f"{self.ns}#{kind}" + ("-" + re.sub(r"[^A-Za-z0-9.-]", "-", name) if name else "")

    def add(self, element: dict) -> str:
        element["creationInfo"] = "_:creationinfo"
        self.elements.append(element)
        return element["spdxId"]

    def package(self, name: str, version: str | None, comment: str, purl_type: str) -> str:
        iri = self.iri("package", name)
        for e in self.elements:  # a runtime dependency can also be a build input: one element, both roles
            if e["spdxId"] == iri:
                e["comment"] += " " + comment
                return iri
        purl = f"pkg:{purl_type}/{name}" + (f"@{version}" if version else "")
        pkg = {"type": "software_Package", "spdxId": iri, "name": name, "comment": comment,
               "software_packageUrl": purl,
               "externalIdentifier": [{"type": "ExternalIdentifier", "externalIdentifierType": "packageUrl",
                                       "identifier": purl}]}
        if version:
            pkg["software_packageVersion"] = version
        return self.add(pkg)

    def relate(self, source: str, kind: str, targets: list[str], scope: str | None = None) -> None:
        self.count += 1
        rel = {"type": "LifecycleScopedRelationship" if scope else "Relationship",
               "spdxId": self.iri("relationship", str(self.count)), "from": source, "relationshipType": kind,
               "to": targets}
        if scope:
            rel["scope"] = scope
        self.add(rel)


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    deb = Path(sys.argv[1])
    arch_linux = deb.name.endswith(".pkg.tar.zst")
    name, version, arch, depends, optional = pacman_info(deb) if arch_linux else deb_info(deb)
    purl = "alpm/arch" if arch_linux else "deb"
    inputs = BUILD_INPUTS_ARCH if arch_linux else BUILD_INPUTS

    g = Graph(f"https://example.com/keymaker/spdx/{name}-{version}-{arch}-{uuid.uuid4()}")
    agent = g.add({"type": "Organization", "spdxId": g.iri("agent", "keymaker"), "name": "Keymaker project (DEMO)"})
    tool = g.add({"type": "Tool", "spdxId": g.iri("tool", "make-sbom"), "name": "keymaker scripts/make-sbom.py"})

    main_pkg = g.package(name, version, f"Built package, architecture {arch}.", purl)
    built = g.elements[-1]
    built["software_primaryPurpose"] = "application"
    built["software_downloadLocation"] = deb.name
    built["verifiedUsing"] = [{"type": "Hash", "algorithm": "sha256",
                               "hashValue": hashlib.sha256(deb.read_bytes()).hexdigest()}]
    licence = g.add({"type": "simplelicensing_LicenseExpression", "spdxId": g.iri("license", "Apache-2.0"),
                     "simplelicensing_licenseExpression": "Apache-2.0"})
    g.relate(main_pkg, "hasDeclaredLicense", [licence])

    runtime = [g.package(d, installed_version(d, arch_linux), "Runtime dependency (Depends).", purl)
               for d in sorted(set(depends))]
    if runtime:
        g.relate(main_pkg, "dependsOn", runtime, scope="runtime")
    # Recommends (Debian) / optdepends (Arch): installed by default with apt, chosen with pacman.
    opt = [g.package(d, installed_version(d, arch_linux), "Optional dependency (Recommends / optdepends).", purl)
           for d in sorted(set(optional) - set(depends))]
    if opt:
        g.relate(main_pkg, "hasOptionalDependency", opt, scope="runtime")
    build = [g.package(b, installed_version(b, arch_linux), "Build input (headers / compiled-in code).", purl)
             for b in (inputs.get(name, []) if arch not in ("all", "any") else [])]
    if build:
        g.relate(main_pkg, "dependsOn", build, scope="build")

    content = [e["spdxId"] for e in g.elements if e["spdxId"] not in (agent, tool)]
    sbom = g.add({"type": "software_Sbom", "spdxId": g.iri("sbom"), "name": f"{name}_{version}_{arch}",
                  "software_sbomType": ["build"], "rootElement": [main_pkg], "element": content})
    data_licence = g.add({"type": "simplelicensing_LicenseExpression", "spdxId": g.iri("license", "CC0-1.0"),
                          "simplelicensing_licenseExpression": "CC0-1.0"})
    g.add({"type": "SpdxDocument", "spdxId": g.iri("document"), "name": f"{name}_{version}_{arch}",
           "dataLicense": data_licence,
           "profileConformance": ["core", "software", "simpleLicensing"],
           "rootElement": [sbom], "element": [sbom, agent, tool, data_licence, *content]})

    creation = {"type": "CreationInfo", "@id": "_:creationinfo", "specVersion": "3.0.1",
                "created": datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "createdBy": [agent], "createdUsing": [tool]}
    json.dump({"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [creation, *g.elements]},
              sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
