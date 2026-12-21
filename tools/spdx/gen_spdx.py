#!/usr/bin/env python3
"""Turn the manifest written by spdx_sbom (spdx.bzl) into an SPDX 2.3 JSON document."""

import argparse
import datetime
import hashlib
import json
import os
import re

_PURPOSE = {
    "cc_library": "LIBRARY",
    "cc_static_library": "LIBRARY",
    "cc_shared_library": "LIBRARY",
    "cc_binary": "APPLICATION",
    "cc_test": "APPLICATION",
}

# Rule kinds whose deps end up statically linked into the output.
_STATIC_LINKERS = {"cc_binary", "cc_test", "cc_static_library", "cc_shared_library"}


def _hashes(path):
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            sha1.update(chunk)
            sha256.update(chunk)
    return sha1.hexdigest(), sha256.hexdigest()


def _sanitize(text):
    return re.sub(r"[^A-Za-z0-9.\-]+", "-", text).strip("-")


def _spdx_id(label):
    return "SPDXRef-Package-" + _sanitize(label.lstrip("@/"))


def _license_expr(licenses):
    ids = []
    for lic in licenses:
        for kind in lic["kinds"]:
            if "licenses/spdx" in kind.get("label", ""):
                lid = kind["name"]
            else:
                lid = "LicenseRef-" + _sanitize(kind["name"])
            if lid not in ids:
                ids.append(lid)
    if not ids:
        return "NOASSERTION"
    return " AND ".join(ids)


def _first(values, key):
    for v in values:
        if v.get(key):
            return v[key]
    return ""


def _created(manifest):
    if manifest.get("created"):
        return manifest["created"]
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    if epoch:
        when = datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc)
    else:
        when = datetime.datetime.now(datetime.timezone.utc)
    return when.strftime("%Y-%m-%dT%H:%M:%SZ")


def build_document(manifest):
    nodes = {n["label"]: n for n in manifest["nodes"]}
    packages = []
    relationships = []
    digest = hashlib.sha256()

    for label in sorted(nodes):
        node = nodes[label]
        meta = node["licenses"] + node["packages"]
        pkg = {
            "SPDXID": _spdx_id(label),
            "name": node["name"],
            "versionInfo": _first(meta, "package_version") or "NOASSERTION",
            "downloadLocation": _first(meta, "package_url") or "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": _license_expr(node["licenses"]),
            "copyrightText": _first(node["licenses"], "copyright_notice") or "NOASSERTION",
            "primaryPackagePurpose": _PURPOSE.get(node["kind"], "OTHER"),
            "comment": "Bazel target %s (%s)" % (label, node["kind"]),
        }
        if pkg["versionInfo"] == "NOASSERTION":
            del pkg["versionInfo"]  # versionInfo is optional; omit when unknown
        if manifest.get("supplier"):
            pkg["supplier"] = manifest["supplier"]
        if node["files"]:
            path = node["files"][0]
            sha1, sha256 = _hashes(path)
            pkg["packageFileName"] = os.path.basename(path)
            pkg["checksums"] = [
                {"algorithm": "SHA1", "checksumValue": sha1},
                {"algorithm": "SHA256", "checksumValue": sha256},
            ]
            digest.update(sha256.encode())
        purl = _first(node["packages"], "purl")
        if purl:
            pkg["externalRefs"] = [{
                "referenceCategory": "PACKAGE-MANAGER",
                "referenceType": "purl",
                "referenceLocator": purl,
            }]
        packages.append(pkg)
        digest.update(label.encode())

        rel_type = "STATIC_LINK" if node["kind"] in _STATIC_LINKERS else "DEPENDS_ON"
        for dep in sorted(set(node["deps"])):
            relationships.append({
                "spdxElementId": _spdx_id(label),
                "relationshipType": rel_type,
                "relatedSpdxElement": _spdx_id(dep),
            })

    describes = [
        {
            "spdxElementId": "SPDXRef-DOCUMENT",
            "relationshipType": "DESCRIBES",
            "relatedSpdxElement": _spdx_id(root),
        }
        for root in manifest["roots"]
    ]

    name = manifest["document_name"]
    creators = ["Tool: bazel-spdx_sbom"]
    if manifest.get("creator_organization"):
        creators.append("Organization: " + manifest["creator_organization"])

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": name,
        "documentNamespace": "%s/%s-%s" % (
            manifest["namespace_prefix"].rstrip("/"), _sanitize(name), digest.hexdigest()),
        "creationInfo": {"created": _created(manifest), "creators": creators},
        "packages": packages,
        "relationships": describes + relationships,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    with open(args.manifest, encoding="utf-8") as f:
        manifest = json.load(f)
    doc = build_document(manifest)
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, ensure_ascii=False)
        f.write("\n")


if __name__ == "__main__":
    main()
