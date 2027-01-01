"""Separate same-job verifier. Never obtain independent review pins from the producer."""
from pathlib import Path
import shutil
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import android_link_trusted_capture as A
import android_link_trusted_normalize as N
sys.path.pop(0)

C, O, T, E, K, D = A.C, A.O, A.T, A.E, A.K, A.D
need = E.need


def read(path, limit, sha):
    info = C.digest(path, limit)
    need(info["sha256"] == sha, "RECEIPT_CHANGED")
    with E.held(path.parent, path.name, info, limit) as f:
        return f.read()


def verify_sources(root, private, obs, env):
    subject = D.request(env)
    bound = obs["subject"]
    need(D.receipt(subject) == D.receipt(bound), "ADMISSION_CHANGED")
    A.check_launcher(private, bound)
    binding = read(private / "fresh-source-binding.json", E.MIB, bound["freshSourceBindingSha256"])
    capability = read(private / "capability.json", E.MIB, bound["capabilitySha256"])
    need(E.strict_json(capability)["phase"] == "VERIFIED", "CAPABILITY")
    verified = A.U.bind_subject(binding, capability, bound, env)
    need(all(bound[k] == v for k, v in verified.items()), "RECEIPT_CHANGED")
    with tempfile.TemporaryDirectory(dir=private) as tmp:
        A.F._bind_sources(root, Path(tmp), subject)
        need((Path(tmp) / "fresh-source-binding.json").read_bytes() == binding, "FRESH_ARCHIVE_PIN")
    receipt = E.strict_json(read(root / "out/build/source-evidence.json", E.MIB,
                                 bound["freshSourceEvidenceSha256"]))
    notices = E.strict_json(read(private / "notices.json", E.MIB, bound["noticeInventorySha256"]))
    need(A.source_groups(receipt, notices) == bound["sourceGroups"], "NOTICE_CHANGED")
    expected = {}
    for group in receipt["groups"]:
        name = group["group"]
        read(private / ("inventory-" + name + ".json"), 32 * E.MIB, group["tree"]["inventorySha256"])
        for n in group["noticeCandidates"]:
            key = name + "/" + n["outputName"]
            info = {k: n[k] for k in ("bytes", "sha256")}
            with E.held(root / "out/licenses", key, info, 32 * E.MIB):
                expected[key] = dict(source=n["sourcePath"], **info)
    need(expected == notices, "NOTICE_CHANGED")


def verify_strip(private, cfg, name, before, shipped):
    abi, filename = name.split("/")[1:]
    slot = private / "strips" / (abi + "-" + filename)
    install = A.compare_install(private, cfg, name, before, shipped)
    need("stripReceiptSha256" in install, "NO_OBSERVED_STRIP")
    record = E.strict_json(read(slot / "strip.json", E.MIB, install["stripReceiptSha256"]))
    # Reproduce the observed strip options against a new copy, never
    # forward original output paths or allow the verifier to edit originals.
    options = []
    for arg in record["argv"]:
        if arg not in ("--strip-unneeded", "--strip-debug", "-g", "-S"):
            break
        options.append(arg)
    tool = private / "ndk" / A.BIN.parent / "original/llvm-strip"
    with tempfile.TemporaryDirectory(dir=private / "scratch") as temp:
        scratch = Path(temp)
        with E.held(slot, "before.so", before, C.MAX_FILE) as src, (scratch / filename).open("xb") as dst:
            shutil.copyfileobj(src, dst)
        rc = A.execute([str(tool), *options, filename], cfg["tools"]["llvm-strip"]["sha256"],
                       scratch, private, scratch, budget=A.R.Budget(private, scratch))
        need(rc == 0 and C.digest(scratch / filename) == shipped, "STRIP_CHAIN")
    return install


def verify_native(private, obs, stage):
    stage("RAW_RECHECK")
    pin = obs["census"]["configSha256"]
    cfg = E.strict_json(read(private / "config.json", E.MIB, pin))
    need(cfg["subject"] == obs["subject"] and cfg["tools"] == obs["tools"], "RECEIPT_CHANGED")
    need(cfg["toolSha256"] == obs["subject"]["toolSha256"] == obs["tools"]["ld.lld"]["sha256"],
         "TOOLCHAIN_MISMATCH")
    need(cfg["buildMachine"] == A.build_machine_tools(), "TOOLCHAIN_MISMATCH")
    for name, info in cfg["tools"].items():
        path = private / "ndk" / A.BIN / name
        if name in ("ld.lld", "llvm-strip"):
            path = private / "ndk" / A.BIN.parent / "original" / name
        actual = path.resolve(strict=True)
        need(actual.is_relative_to(private / "ndk") and C.digest(actual) == info, "TOOLCHAIN_MISMATCH")
    E.exact(obs["links"], E.LINKS)
    E.exact(obs["sdk"]["prebuilts"], E.SDK)
    with E.held(private, "owner-census.json", obs["ownerCensus"], 32 * E.MIB) as f:
        census = E.strict_json(f.read())
    E.exact(census["processStages"], K.STAGES)
    reports = {k: census["processStages"][k] for k in K.STAGES}
    N.verify_custody(private, pin, census, reports, obs)
    ledger = private / "ledger"
    counts = O.summarize(ledger, pin, cfg, time.monotonic_ns())
    need(all(obs["census"][k] == v for k, v in counts.items() if k != "elapsedNs"), "RAW_CHANGED")
    work = C.canonical(cfg["work"])
    libs = A.F.M.S.verify_generated_jni_link(work / "mpv-android")
    tool = private / "ndk" / A.BIN.parent / "original/ld.lld"
    payload = {}
    for before, (abi, role) in C.exact_roles(work).items():
        stage("RELINK_RECHECK")
        name = f"lib/{abi}/lib{role}.so"
        row = obs["links"][name]
        slot = ledger / "captures" / f"{abi}-{role}"
        inputs, kinds, selected = A.replay_one(slot, before, tool, cfg["toolSha256"], private, verify=True)
        need((inputs, kinds, selected) == (row["inputs"], row["kinds"], row["selected"])
             and C.digest(before) == row["rawReplay"], "REPLAY_MISMATCH")
        stage("STRIP_RECHECK")
        payload[name] = C.digest(libs / name[4:])
        need(payload[name] == row["shipped"] and verify_strip(private, cfg, name,
             row["rawReplay"], payload[name]) == row["install"], "STRIP_CHAIN")
    stage("SDK")
    for abi, triple in A.TRIPLES.items():
        name = f"lib/{abi}/libc++_shared.so"
        path = private / "ndk" / A.BIN.parent / "sysroot/usr/lib" / triple / "libc++_shared.so"
        payload[name] = C.digest(libs / name[4:])
        need(payload[name] == C.digest(path) == obs["sdk"]["prebuilts"][name]["binary"], "SDK_BINARY_CHANGED")
    for key, info in obs["sdk"]["metadata"].items():
        need(C.digest(private / "ndk" / key) == info, "SDK_METADATA")
    stage("GENERATED")
    with tempfile.TemporaryDirectory(dir=private) as temp:
        (Path(temp) / "generated").mkdir(mode=0o700)
        need(A.collect_generated(work, Path(temp)) == obs["generated"], "GENERATED_CHANGED")
    stage("ZIP_RECHECK")
    for name, info in payload.items():
        need(C.digest(private / "installed" / name) == info, "ZIP_BYTES")
    need(T.sha(E.canonical(payload)) == obs["installedInventorySha256"], "ZIP_BYTES")
    A.check_zip(private / "package/android-runtime.zip", obs["runtimeZip"], payload)
    N.verify_custody(private, pin, census, reports, obs)
    return T.sha(E.canonical({"payload": payload, "owner": obs["ownerCensus"], "zip": obs["runtimeZip"]}))


def inventory(private, obs, pin, native):
    """Commit to selected bytes in trace order. Attribution still needs independent review."""
    bound = obs["subject"]
    need(bound["reviewRulesSha256"] == A.review_rules(), "REVIEW_PIN")
    E.exact(bound["sourceGroups"], E.GROUPS)
    headers = {}
    for group, identity in bound["sourceGroups"].items():
        files = E.strict_json(read(private / ("inventory-" + group + ".json"),
                                   32 * E.MIB, identity["inventorySha256"]))
        headers[group] = {k: v for k, v in files.items()
                          if k.lower().endswith((".h", ".hh", ".hpp", ".hxx", ".inc", ".inl"))}
    outputs, occurrences = {}, {}
    for role, row in obs["links"].items():
        objects, members = [], []
        for position, selected in enumerate(row["selected"]):
            key = selected["input"]
            kind = row["kinds"][key]
            info = row["inputs"][key]
            if kind == "shared":
                continue
            if kind == "archive":
                member = selected["member"]
                members.append([position, info["sha256"], member["offset"],
                                T.sha(member["name"].encode()), member["sha256"]])
                info = member
            need(kind in ("object", "archive") and E.pin(info["sha256"]), "SOURCE_INVENTORY")
            objects.append([position, info["sha256"]])
        need(objects, "SOURCE_INVENTORY")
        outputs[role], occurrences[role] = objects, members
    E.exact(outputs, E.LINKS)
    E.exact(obs["sdk"]["metadata"], {"NOTICE", "package.xml", "source.properties"})
    E.exact(obs["sdk"]["prebuilts"], E.SDK)
    E.exact(obs["generated"], A.G.ARCHES)
    fields = dict(nativeSha256=native, observationSha256=pin["sha256"],
                  reviewRulesSha256=bound["reviewRulesSha256"], admissionSha256=bound["admissionSha256"],
                  sourceReceiptSha256=bound["freshSourceEvidenceSha256"],
                  sourceInventorySha256=E.digest(E.canonical(bound["sourceGroups"])),
                  headerInventorySha256=E.digest(E.canonical(headers)),
                  selectedOutputsSha256=E.digest(E.canonical(outputs)),
                  archiveOccurrencesSha256=E.digest(E.canonical(occurrences)),
                  generatedSha256=E.digest(E.canonical(obs["generated"])),
                  sdkComponentsSha256=E.digest(E.canonical(obs["sdk"])),
                  noticeInventorySha256=bound["noticeInventorySha256"],
                  toolchainReceiptSha256=obs["toolchainReceiptSha256"],
                  ownerCensusSha256=obs["ownerCensus"]["sha256"],
                  payloadSha256=obs["installedInventorySha256"], runtimeZipSha256=obs["runtimeZip"]["sha256"])
    return dict(fields, evidenceSha256=E.digest(E.canonical(fields)))


def finish(private, obs, pin, intake, mark, hashes):
    native = verify_native(private, obs, mark)
    mark("INVENTORY")
    fields = inventory(private, obs, pin, native)
    if intake == "":
        hashes.update(fields)
        return A.Result.OBSERVED
    mark("NORMALIZE")
    hashes["nativeSha256"] = native
    hashes["normalizedSha256"] = normalize(private, pin, intake, obs["subject"]["runId"])
    return "OK"


def normalize(private, observation_pin, intake_sha, run):
    # Independent private provisioning only. A missing review is a HOLD,
    # when live review was requested. No self-issued intake.
    need(intake_sha and intake_sha != "missing", "INTAKE_MISSING")
    need(E.pin(intake_sha), "INTAKE_PIN")
    base = private.parent / ("rf-gpl-intake-" + str(run))
    need(base.is_dir(), "INTAKE_MISSING")
    T.private_root(base)
    index = E.strict_json(read(base / "index.json", E.MIB, intake_sha))
    E.exact(index, {"subject", "reviewSha256", "observationSha256"})
    need(index["observationSha256"] == observation_pin["sha256"], "INTAKE_PIN")
    subject = index["subject"]
    E.subject_check(subject)
    review = read(base / "review.json", 32 * E.MIB, index["reviewSha256"])
    sources = {name: (read(base / (name + ".json"), 32 * E.MIB, refs["provenanceSha256"]),
                      read(base / (name + ".notice"), 64 * E.MIB, refs["noticeSha256"]))
               for name, refs in subject["sdkComponents"].items()}
    raw, result = N.normalize(private, private / "normalized", observation_pin=observation_pin,
                              expected_subject=subject, review_raw=review, review_pin=index["reviewSha256"],
                              sdk_sources=sources)
    need(result["storedBytesAndStructureVerified"] is True and all(result[k] is False for k in E.NEGATIVE),
         "NORMALIZED_SUBJECT")
    return T.sha(raw)


def main():
    stage = "VERIFY"
    def mark(value):
        nonlocal stage
        stage = value
    hashes = {}
    try:
        T.nonroot_runner()
        T.observed_limits()
        request = E.strict_json(sys.stdin.buffer.read(16385))
        E.exact(request, {"pin", "private", "env", "intake"})
        private = T.private_root(request["private"])
        root = Path.cwd()
        pin = request["pin"]
        with E.held(private, "observations.json", pin, 32 * E.MIB) as f:
            obs = E.strict_json(f.read())
        env = request["env"]
        need(obs["subject"]["toolSha256"] == A.O.GPL_LINKER_SHA and
             obs["schema"] == "android-trusted-local-observation-v1" and
             all(obs[k] is False for k in E.NEGATIVE), "TRUSTED_SOURCE_TOOL")
        mark("SOURCE_RECHECK")
        verify_sources(root, private, obs, env)
        code = finish(private, obs, pin, request["intake"], mark, hashes)
        A.Result.emit("COMPLETE", code, **hashes)
        return 0
    except Exception as error:
        A.Result.emit(stage, A.Result.reason(error), **hashes)
        return 125


if __name__ == "__main__":
    sys.exit(main())
