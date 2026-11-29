#!/usr/bin/env python3
"""Write an SPDX 2.3 JSON SBOM for a Keymaker .deb (docs/GATEWAY.md §13.1).

Run on the machine that built the package, so the versions recorded are the
ones it was compiled and linked against:

  scripts/make-sbom.py build/release/teton-gateway_0.2.0~debian13_arm64.deb > sbom.spdx.json

Records: the package itself (with its SHA-256), every runtime dependency from
its control file (DEPENDS_ON, version as installed on the build host when
present), and, for compiled packages (not architecture "all"), the build-time
libraries whose code is compiled in (headers or static code: nlohmann-json,
and the -dev packages of the linked libraries).
Standard library only; dpkg-deb and dpkg-query must be available.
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


def run(*cmd: str) -> str:
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout.strip()


def installed_version(pkg: str) -> str | None:
    try:
        v = run("dpkg-query", "-W", "-f=${Version}", pkg)
    except subprocess.CalledProcessError:
        return None
    return v or None


def spdx_id(name: str) -> str:
    return "SPDXRef-Package-" + re.sub(r"[^A-Za-z0-9.-]", "-", name)


def package(name: str, version: str | None, comment: str) -> dict:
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
                          "referenceLocator": f"pkg:deb/{name}" + (f"@{version}" if version else "")}],
    }


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__, file=sys.stderr)
        return 2
    deb = Path(sys.argv[1])
    field = lambda f: run("dpkg-deb", "-f", str(deb), f)  # noqa: E731
    name, version, arch = field("Package"), field("Version"), field("Architecture")
    depends = [re.split(r"[ (]", alt.strip())[0] for alt in field("Depends").split(",") if alt.strip()]
    depends = [d.split("|")[0].strip() for d in depends]

    main_pkg = package(name, version, f"Built package, architecture {arch}.")
    main_pkg["checksums"] = [{"algorithm": "SHA256", "checksumValue": hashlib.sha256(deb.read_bytes()).hexdigest()}]
    main_pkg["licenseDeclared"] = "Apache-2.0"
    main_pkg["packageFileName"] = deb.name

    packages = [main_pkg]
    relationships = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                      "relatedSpdxElement": main_pkg["SPDXID"]}]
    for d in sorted(set(depends)):
        packages.append(package(d, installed_version(d), "Runtime dependency (Depends)."))
        relationships.append({"spdxElementId": main_pkg["SPDXID"], "relationshipType": "DEPENDS_ON",
                              "relatedSpdxElement": spdx_id(d)})
    for b in (BUILD_INPUTS.get(name, []) if arch != "all" else []):
        packages.append(package(b, installed_version(b), "Build input (headers / compiled-in code)."))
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
