"""Private GPL observation -> existing structural validator, no admission.

The caller must independently supply the expected subject, observation pin
and reviewed attribution pin. Never infer attribution from an object filename.
"""
from pathlib import Path
import shutil
import tarfile

import android_link_evidence as E
import android_link_trusted_replay as R
import android_link_trusted_custody as K
import android_link_owner as O
import android_link_capture_v2 as C
import android_link_trusted_process as T

need = E.need


def source_catalog(private, subject, obs, sdk_sources):
    catalog = {}
    for name, group in subject["sourceGroups"].items():
        leaf = "inventory-" + name + ".json"
        info = C.digest(private / leaf, 32 * E.MIB)
        need(info["sha256"] == group["inventorySha256"], "SOURCE_INVENTORY")
        with E.held(private, leaf, info, 32 * E.MIB) as f:
            catalog[("source", name)] = E.strict_json(f.read())
    E.exact(sdk_sources, subject["sdkComponents"])
    for name, component in subject["sdkComponents"].items():
        raw, notice = sdk_sources[name]
        need(E.digest(raw) == component["provenanceSha256"] and 0 < len(notice) <= 64 * E.MIB and
             E.digest(notice) == component["noticeSha256"], "SDK_PROVENANCE")
        record = E.strict_json(raw)
        E.exact(record, {"component", "metadata", "revision", "files", "binaries"})
        need(record["metadata"] == obs["sdk"]["metadata"] and record["component"] == name
             and E.pin(record["revision"], 40), "SDK_PACKAGE")
        if name == "libcxx":
            need(record["binaries"] == subject["sdkPrebuilt"], "SDK_COMPONENT_BINARIES")
        catalog[("sdk", name)] = record["files"]
    return catalog


def attribution(unit, expected, subject, generated, arch, origin, catalog):
    E.exact(unit, {"binary", "sourcePath", "sourceSha256", "noticeSha256", "generated"})
    need(E.meta(unit["binary"], C.MAX_FILE) == expected, "UNIT_BINARY")
    E.safe_name(unit["sourcePath"])
    inventory = catalog[(origin["kind"], origin["id"])]
    source = inventory.get(unit["sourcePath"], {})
    need(E.pin(unit["sourceSha256"]) and source.get("kind") == "file" and
         source.get("sha256") == unit["sourceSha256"], "UNIT_SOURCE")
    if origin["kind"] == "sdk":
        notice = subject["sdkComponents"][origin["id"]]["noticeSha256"]
    else:
        notice = subject["sourceGroups"][origin["id"]]["noticeEvidenceSha256"]
    need(unit["noticeSha256"] == notice, "UNIT_NOTICE")
    need(type(unit["generated"]) is dict, "UNIT_GENERATED")
    for name, info in unit["generated"].items():
        need(name in generated[arch] and E.meta(info, 64 * E.MIB) ==
             {k: generated[arch][name][k] for k in ("bytes", "sha256")}, "UNIT_GENERATED")


def members_for(row, review, subject, generated, arch, tar_path, catalog, role):
    selected = {}
    for item in row["selected"]:
        key = item["input"]
        need(key in row["kinds"], "SELECTION_SCOPE")
        member = item.get("member")
        offset = str(member["offset"]) if member else "direct"
        need((member is not None) == (row["kinds"][key] == "archive"), "SELECTION_KIND")
        group = selected.setdefault(key, {})
        need(offset not in group, "DUPLICATE_SELECTION")
        group[offset] = member
    E.exact(review, row["kinds"])
    result = {}
    with E.held(tar_path.parent, tar_path.name, row["materials"]["reproduce.tar"], C.MAX_FILE) as stream:
        E.tar_preflight(stream)
        with tarfile.open(fileobj=stream, mode="r:") as tar:
            for entry in tar:
                key = entry.name.removeprefix("reproduce/")
                info = row["inputs"][key]
                origin, archive = None, []
                kind = row["kinds"].get(key, "linker-metadata")
                if kind != "linker-metadata":
                    evidence = review[key]
                    E.exact(evidence, {"input", "origin", "units"})
                    need(E.meta(evidence["input"], C.MAX_FILE) == info, "INPUT_PIN")
                    origin = evidence["origin"]
                    E.origin_check(origin, subject)
                    units = evidence["units"]
                    chosen = selected.get(key, {})
                    if kind == "linker-script":
                        template, script = R.version_bytes(role)
                        leaf = f"lib{role}/lib{role}.v"
                        unit = units["generated"]
                        E.exact(units, {"generated"})
                        need(not chosen and key.endswith(f"/ffmpeg/_build_{arch}/lib{role}/lib{role}.ver") and
                             info == dict(bytes=len(script), sha256=E.digest(script)) and
                             origin["kind"] == "source" and origin["id"] == "ffmpeg" and
                             unit["sourcePath"] == leaf and unit["sourceSha256"] == E.digest(template),
                             "VERSION_SCRIPT")
                        attribution(unit, info, subject, generated, arch, origin, catalog)
                        result[entry.name] = dict(meta=info, origin=origin, kind=kind, archiveMembers=[])
                        continue
                    E.exact(units, chosen)
                    if kind == "archive":
                        with tar.extractfile(entry) as data:
                            actual = E.ar_inventory(data, entry.size)
                        need(set(chosen) <= {str(n) for n in actual}, "MEMBER_SCOPE")
                        for offset, meta in actual.items():
                            index = str(offset)
                            if index in chosen:
                                need(chosen[index] == dict(offset=offset, **meta), "MEMBER_IDENTITY")
                                attribution(units[index], {k: meta[k] for k in ("bytes", "sha256")},
                                            subject, generated, arch, origin, catalog)
                            archive.append(dict(offset=offset, **meta,
                                                disposition="selected" if index in chosen else "discarded"))
                    else:
                        need(set(chosen) == {"direct"}, "DIRECT_SELECTION")
                        attribution(units["direct"], info, subject, generated, arch, origin, catalog)
                result[entry.name] = dict(meta=info, origin=origin, kind=kind, archiveMembers=archive)
    return result


def copy_held(path, dest, info, cap):
    with E.held(path.parent, path.name, info, cap) as src, dest.open("xb") as out:
        shutil.copyfileobj(src, out)
    need(C.digest(dest, cap) == info, "NORMALIZED_COPY")
    return info


def verify_custody(private, config, census, reports, obs):
    K.processes(private, reports)
    K.checkpoint(private, config, census["rawSlots"], sealed=True)
    need(C.digest(private / "config.json")["sha256"] == config and
         C.digest(private / "ledger/owner-state.json") == census["ledger"], "LEDGER_CHANGED")
    need({p.name: O.slot_manifest(p, O.FILE_CAP)[0] for p in (private / "relays").iterdir()}
         == census["relays"], "REPLAY_CHANGED")
    need(C.digest(private / "package/android-runtime.zip") == obs["runtimeZip"], "ZIP_CHANGED")
    for name, info in obs["sdk"]["metadata"].items():
        with E.held(private / "generated", name, info, 64 * E.MIB):
            pass


def normalize(private, dest, *, observation_pin, expected_subject, review_raw, review_pin, sdk_sources):
    """Build a new local evidence tree only with separately bound review data."""
    private = T.private_root(private)
    subject = expected_subject
    E.subject_check(subject)
    need(subject["profile"] == "gpl" and E.digest(review_raw) == review_pin, "REVIEW_PIN")
    review = E.strict_json(review_raw)
    E.exact(review, {"subjectSha256", "observationSha256", "runtimeZipSha256", "links"})
    need(review["subjectSha256"] == E.digest(E.canonical(subject)) and
         review["observationSha256"] == observation_pin["sha256"], "REVIEW_SUBJECT")
    E.exact(review["links"], E.LINKS)
    with E.held(private, "observations.json", observation_pin, 32 * E.MIB) as f:
        obs = E.strict_json(f.read())
    need(review["runtimeZipSha256"] == obs["runtimeZip"]["sha256"] and
         subject["candidateArtifactSha256"] != review["runtimeZipSha256"], "REVIEW_ZIP")
    bound = obs["subject"]
    need(obs["schema"] == "android-trusted-local-observation-v1" and
         all(obs[k] is False for k in E.NEGATIVE) and
         bound["recipeRevision"] == subject["recipeHead"] and bound["recipeTree"] == subject["recipeTree"] and
         bound["sourceGroups"] == subject["sourceGroups"] and
         obs["toolchainReceiptSha256"] == subject["toolchainReceiptSha256"] and
         bound["freshSourceEvidenceSha256"] == subject["sourceReceiptSha256"] and
         bound["noticeInventorySha256"] == subject["noticeReceiptSha256"] and
         {k: obs["tools"][k] for k in E.TOOLS} == subject["tools"] and
         obs["installedInventorySha256"] == E.digest(E.canonical(subject["runtimeLibraries"])),
         "NORMALIZED_SUBJECT")
    catalog = source_catalog(private, subject, obs, sdk_sources)
    E.exact(obs["links"], E.LINKS)
    E.exact(obs["sdk"]["prebuilts"], E.SDK)
    with E.held(private, "owner-census.json", obs["ownerCensus"], 32 * E.MIB) as f:
        census = E.strict_json(f.read())
    config = obs["census"]["configSha256"]
    need(census["beforeSha256"] == census["afterSha256"] == E.digest(E.canonical(census["rawSlots"])),
         "CENSUS_PIN")
    reports = {name: census["processStages"][name] for name in K.STAGES}
    E.exact(census["processStages"], K.STAGES)
    verify_custody(private, config, census, reports, obs)
    E.exact(obs["generated"], C.ARCH)
    for arch, records in obs["generated"].items():
        need(arch in C.ARCH, "GENERATED_ARCH")
        for leaf, info in records.items():
            with E.held(private / "generated" / arch, leaf, {k: info[k] for k in ("bytes", "sha256")}, 64 * E.MIB):
                pass
    dest = Path(dest)
    need(dest.is_absolute() and dest.resolve() == dest and dest.parent == private, "NORMALIZED_ROOT")
    dest.mkdir(mode=0o700)
    links, sdk = {}, {}
    total = 0
    for name, row in sorted(obs["links"].items()):
        _, abi, filename = name.split("/")
        arch = next(k for k, v in C.ARCH.items() if v == abi)
        role = abi + "-" + filename[3:-3]
        capture = private / "ledger/captures" / role
        replay = private / "relays" / role
        strip = private / "strips" / (abi + "-" + filename)
        need("stripReceiptSha256" in row["install"], "NO_OBSERVED_STRIP")
        need(census["relays"][role] == row["retained"], "REPLAY_PIN")
        strip_meta = census["rawSlots"]["strips/" + strip.name]["strip.json"]
        need(strip_meta["sha256"] == row["install"]["stripReceiptSha256"], "STRIP_PIN")
        # Copy only exact retained raw leaves. Never synthesize a relink from
        # the original binary or invent an argv for an unchanged install.
        source = {"argv.json": (capture / "start.json", row["originalCommand"]),
                  "before-strip.so": (strip / "before.so", row["rawReplay"]),
                  "after-strip.so": (private / "installed" / name, row["shipped"]),
                  "strip-argv.json": (strip / "strip.json", strip_meta)}
        source.update({("why-extract.txt" if k == "why.txt" else k): (capture / k, v)
                       for k, v in row["materials"].items()})
        source.update({k: (replay / k, v) for k, v in row["retained"].items()})
        E.exact(source, E.CAPS)
        target = dest / "links" / name
        target.mkdir(parents=True)
        files = {}
        for leaf, (path, info) in source.items():
            total += info["bytes"]
            need(total <= E.TOTAL_CAP, "NORMALIZED_CAP")
            files[leaf] = copy_held(path, target / leaf, info, E.CAPS[leaf])
        members = members_for(row, review["links"][name], subject, obs["generated"], arch,
                              target / "reproduce.tar", catalog, filename[3:-3])
        links[name] = dict(files=files, reproduceMembers=members, relink=dict(
            linkerSha256=subject["tools"]["ld.lld"]["sha256"],
            originalResponseSha256=row["response"]["sha256"],
            inputInventorySha256=E.digest(E.canonical(members)),
            relinkResponseSha256=files["relink-response.txt"]["sha256"],
            relocationSha256=files["relocation.json"]["sha256"]), strip=dict(
            toolSha256=subject["tools"]["llvm-strip"]["sha256"],
            inputSha256=files["before-strip.so"]["sha256"],
            outputSha256=files["after-strip.so"]["sha256"], argvSha256=strip_meta["sha256"]))
    for name in E.SDK:
        target = dest / "sdk" / name
        target.parent.mkdir(parents=True)
        info = obs["sdk"]["prebuilts"][name]["binary"]
        sdk[name] = dict(component="libcxx", binary=copy_held(private / "installed" / name,
                                                             target, info, 256 * E.MIB))
    raw = E.canonical(dict(schema="android-link-evidence-observation-v1", subject=subject,
                           claims=E.NEGATIVE, links=links, sdkPrebuilt=sdk))
    result = E.validate(raw, dest, expected_subject=subject)
    verify_custody(private, config, census, reports, obs)
    return raw, dict(result, reviewSha256=review_pin, observationSha256=observation_pin["sha256"])
