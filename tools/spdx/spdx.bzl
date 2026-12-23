"""Generates an SPDX 2.3 JSON SBOM with one package per Bazel target."""

load("@rules_cc//cc/common:cc_info.bzl", "CcInfo")
load("@rules_license//rules:providers.bzl", "LicenseInfo", "PackageInfo")

SpdxNodesInfo = provider(
    doc = "Targets collected for the SPDX SBOM.",
    fields = {
        "nodes": "depset of JSON strings, one per target",
        "files": "depset of File: outputs to checksum",
    },
)

_DEP_ATTRS = ["deps", "implementation_deps"]

# Empty library that rules_cc adds to every cc_binary.
_IGNORED_DEPS = [Label("@rules_cc//:link_extra_lib")]

def _str_or_empty(value):
    return value if value else ""

def _metadata_targets(attr):
    # Bazel renamed applicable_licenses to package_metadata.
    if hasattr(attr, "package_metadata"):
        return attr.package_metadata or []
    return getattr(attr, "applicable_licenses", None) or []

def _license_data(ctx):
    licenses = []
    packages = []
    for t in _metadata_targets(ctx.rule.attr):
        if LicenseInfo in t:
            li = t[LicenseInfo]
            licenses.append(struct(
                kinds = [
                    struct(
                        name = k.name,
                        label = str(getattr(k, "label", "")),
                    )
                    for k in li.license_kinds
                ],
                copyright_notice = _str_or_empty(li.copyright_notice),
                package_name = _str_or_empty(li.package_name),
                package_version = _str_or_empty(li.package_version),
                package_url = _str_or_empty(li.package_url),
            ))
        if PackageInfo in t:
            p = t[PackageInfo]
            packages.append(struct(
                package_name = _str_or_empty(getattr(p, "package_name", "")),
                package_version = _str_or_empty(getattr(p, "package_version", "")),
                package_url = _str_or_empty(getattr(p, "package_url", "")),
                purl = _str_or_empty(getattr(p, "purl", "")),
            ))
    return licenses, packages

def _own_outputs(target):
    files = []
    if CcInfo in target:
        for linker_input in target[CcInfo].linking_context.linker_inputs.to_list():
            if linker_input.owner != target.label:
                continue
            for lib in linker_input.libraries:
                f = lib.static_library or lib.pic_static_library
                if f:
                    files.append(f)
    if not files:
        exe = target[DefaultInfo].files_to_run.executable
        if exe:
            files.append(exe)
    return files

def _spdx_aspect_impl(target, ctx):
    dep_labels = []
    trans_nodes = []
    trans_files = []
    for attr_name in _DEP_ATTRS:
        for dep in getattr(ctx.rule.attr, attr_name, None) or []:
            if SpdxNodesInfo in dep and dep.label not in _IGNORED_DEPS:
                dep_labels.append(str(dep.label))
                trans_nodes.append(dep[SpdxNodesInfo].nodes)
                trans_files.append(dep[SpdxNodesInfo].files)

    licenses, packages = _license_data(ctx)
    files = _own_outputs(target)

    node = json.encode(struct(
        label = str(target.label),
        name = target.label.name,
        kind = ctx.rule.kind,
        files = [f.path for f in files],
        deps = dep_labels,
        licenses = licenses,
        packages = packages,
    ))
    return [SpdxNodesInfo(
        nodes = depset([node], transitive = trans_nodes),
        files = depset(files, transitive = trans_files),
    )]

spdx_aspect = aspect(
    implementation = _spdx_aspect_impl,
    attr_aspects = _DEP_ATTRS,
)

def _spdx_sbom_impl(ctx):
    nodes = depset(transitive = [d[SpdxNodesInfo].nodes for d in ctx.attr.deps])
    files = depset(transitive = [d[SpdxNodesInfo].files for d in ctx.attr.deps])

    manifest = ctx.actions.declare_file(ctx.label.name + ".manifest.json")
    ctx.actions.write(manifest, json.encode(struct(
        document_name = ctx.attr.document_name or ctx.label.name,
        namespace_prefix = ctx.attr.namespace_prefix,
        creator_organization = ctx.attr.creator_organization,
        supplier = ctx.attr.supplier,
        created = ctx.attr.created,
        roots = [str(d.label) for d in ctx.attr.deps],
        nodes = [json.decode(n) for n in nodes.to_list()],
    )))

    args = ctx.actions.args()
    args.add("--manifest", manifest)
    args.add("--out", ctx.outputs.out)
    ctx.actions.run(
        executable = ctx.executable._generator,
        arguments = [args],
        inputs = depset([manifest], transitive = [files]),
        outputs = [ctx.outputs.out],
        mnemonic = "SpdxSbom",
        progress_message = "Generating SPDX 2.3 SBOM %{output}",
    )
    return [DefaultInfo(files = depset([ctx.outputs.out]))]

spdx_sbom = rule(
    implementation = _spdx_sbom_impl,
    doc = "Writes an SPDX 2.3 JSON SBOM covering `deps` and everything they depend on.",
    attrs = {
        "deps": attr.label_list(
            aspects = [spdx_aspect],
            mandatory = True,
            doc = "Top-level targets the SBOM describes (DOCUMENT DESCRIBES).",
        ),
        "out": attr.output(mandatory = True, doc = "Output file, e.g. foo.spdx.json"),
        "document_name": attr.string(doc = "SPDX document name (default: target name)."),
        "namespace_prefix": attr.string(
            default = "https://example.com/spdxdocs",
            doc = "Prefix for documentNamespace; a content hash is appended.",
        ),
        "creator_organization": attr.string(
            doc = "Adds 'Organization: <value>' to creationInfo.creators.",
        ),
        "supplier": attr.string(
            doc = "Supplier of the main repository's packages, e.g. 'Organization: ACME' or 'Person: Jane Doe'.",
        ),
        "created": attr.string(
            doc = "Fixed creation time (YYYY-MM-DDThh:mm:ssZ) for reproducible output. " +
                  "Default: SOURCE_DATE_EPOCH if set, else the current time.",
        ),
        "_generator": attr.label(
            default = "//tools/spdx:gen_spdx",
            executable = True,
            cfg = "exec",
        ),
    },
)
