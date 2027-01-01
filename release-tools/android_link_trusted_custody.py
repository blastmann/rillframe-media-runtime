"""In-memory stage pins for private raw material. No external attestation."""
import android_link_evidence as E
import android_link_owner as O
import android_link_trusted_process as T

need = E.need
STAGES = ("native-0", "native-1", "native-2", "native-3", "package")


def processes(private, reports):
    need(tuple(reports) == STAGES[:len(reports)], "STAGE_ORDER")
    expected = {name + suffix for name in reports for suffix in (".json", ".log", ".processes.jsonl")}
    actual = {p.name for p in private.iterdir() if p.name.startswith(("native-", "package."))
              or p.name.endswith((".log", ".processes.jsonl"))}
    need(actual == expected, "PROCESS_CENSUS")
    for name, pins in reports.items():
        for suffix, info in pins.items():
            need(O.slot_file(private / (name + suffix), O.FILE_CAP) == info, "PROCESS_CHANGED")
        report = T.read_json(private / (name + ".json"))
        need(report["processHistorySha256"] == pins[".processes.jsonl"]["sha256"]
             and report["ownedCleanupVerified"] is True and report["peakProcesses"] > 0, "PROCESS_HISTORY")


def record_stage(private, reports, name, report):
    need(name == STAGES[len(reports)], "STAGE_ORDER")
    T.write_json(private / (name + ".json"), report)
    reports[name] = {suffix: O.slot_file(private / (name + suffix), O.FILE_CAP)
                     for suffix in (".json", ".log", ".processes.jsonl")}
    need(T.read_json(private / (name + ".json")) == report, "REPORT_CHANGED")
    processes(private, reports)


def snapshot(private, config_pin):
    """Capture exact owner call, capture, strip, pin and stream maps."""
    ledger = private / "ledger"
    need({p.name for p in ledger.iterdir()} ==
         {"owner.lock", "owner-state.json", "calls", "captures"}, "LEDGER_CENSUS")
    state = O.load_state(ledger, config_pin)
    maps = {}
    for directory, expected in (("calls", state["slotPins"]), ("captures", state["completedRoles"])):
        root = T.private_root(ledger / directory)
        need({p.name for p in root.iterdir()} == set(expected), "RAW_CENSUS")
        for key in expected:
            rows, _, pin = O.slot_manifest(root / key, O.FILE_CAP)
            maps[directory + "/" + key] = rows
            if directory == "calls":
                need(state["slotPins"][key]["call"] == pin, "CALL_CHANGED")
                call = T.read_json(root / key / "call.json")
                if call["kind"] == "SELECTED":
                    need(call["role"] in state["completedRoles"], "ROLE_CENSUS")
                    maps["binding/" + call["role"]] = state["slotPins"][key]["capture"]
            else:
                need(maps["binding/" + key] == pin, "CAPTURE_CHANGED")
    strips = T.private_root(private / "strips")
    pins = T.private_root(private / "strip-pins")
    keys = {p.name for p in strips.iterdir()}
    allowed = {n.split("/")[1] + "-" + n.split("/")[2] for n in E.LINKS | E.SDK}
    need(keys <= allowed and keys == {p.name for p in pins.iterdir()}, "STRIP_CENSUS")
    for key in keys:
        rows, _, _ = O.slot_manifest(strips / key, O.FILE_CAP)
        need(set(rows) == {"before.so", "strip.json", "stdout.bin", "stderr.bin"}, "STRIP_FILES")
        need(T.read_json(pins / key) == rows["strip.json"], "STRIP_RECEIPT")
        maps["strips/" + key] = rows
        maps["strip-pins/" + key] = O.slot_file(pins / key, 16384)
    return maps


def checkpoint(private, config_pin, previous, *, sealed=False):
    current = snapshot(private, config_pin)
    need(all(current.get(k) == v for k, v in previous.items()) and
         (not sealed or current == previous), "RAW_CHANGED")
    return current
