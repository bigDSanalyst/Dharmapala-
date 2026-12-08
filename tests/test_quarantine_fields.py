"""What a quarantine record keeps beside its trigger (docs/monitor-boundary.md, section 5).

The monitor (P0) fills the three fields slice 4a left empty, and parses none
of what it keeps:
- artifacts: what a refused file_write would have written, from the call's
  arguments, kept once under its hash (blobs/<sha256>);
- kernel_telemetry: the raw trace of a refused shell call's last run in P0,
  the critic's rehearsal or the run the guard withheld, matched to the
  report by the call itself (traces/<q_index>.json);
- pivot_chain: the earlier records that share a hash with it: the same
  call, the same staged bytes, the same trace.
What it keeps is capped, and checked offline against the records."""
import hashlib
import json
import os
import re

import pytest

import tests.support  # noqa: F401
import guarded_agent as ga
import monitor
import verify
from signing import default_signer
from tests.test_jail import needs_jail


def _sha(data): return hashlib.sha256(data).hexdigest()

def _stream(m, root):
    folder = os.path.join(root, m.session)
    records, checkpoint = monitor.load_quarantine(folder)
    monitor.check_quarantine(records, checkpoint, m.verifier, m.session, folder=folder)
    return records, folder

def _local(tmp_path, folder=True):
    return monitor.Monitor(default_signer("Monitor"), tmp_path / "work",
                           quarantine=(tmp_path / "q") if folder else None)


@pytest.mark.parametrize("by", ["cw_vfs", "the Vow"])
def test_a_refused_write_keeps_what_it_would_have_written(tmp_path, by):
    """Refused by the monitor itself (a path outside the workdir) or by the
    critic (a write the Vow forbids): the bytes are kept under their hash."""
    if by == "cw_vfs":
        mon = monitor.RemoteMonitor(tmp_path / "w", quarantine=tmp_path / "q")
        path = "../outside.txt"
        assert mon.call("file_write", space="real", path=path, content="payload é")["result"]["ok"] is False
    else:
        gate, _ = ga.setup(tmp_path / "w", quarantine=tmp_path / "q")
        mon, path = gate.monitor, "/etc/dharma_x"
        detail, error = gate.run("c0", "file_write", {"path": path, "content": "payload é"})
        assert error and "refused before running" in detail, detail
    [rec], folder = _stream(mon, tmp_path / "q")
    data = "payload é".encode()
    assert rec["trigger"]["layer"] == ("cw_vfs" if by == "cw_vfs" else "vow")
    assert rec["artifacts"] == [{"relpath": path, "size": len(data), "sha256": _sha(data),
                                 "blob_ref": f"blobs/{_sha(data)}"}]
    with open(os.path.join(folder, rec["artifacts"][0]["blob_ref"]), "rb") as f: assert f.read() == data
    assert rec["kernel_telemetry"]["trace_sha256"] is None and rec["pivot_chain"] == []


@needs_jail
def test_a_shell_call_the_critic_refused_keeps_its_rehearsals_trace(tmp_path):
    gate, _ = ga.setup(tmp_path / "w", quarantine=tmp_path / "q")
    detail, error = gate.run("c0", "shell", {"cmd": "cat /etc/passwd"})
    assert error and "refused before running" in detail, detail
    [rec], folder = _stream(gate.monitor, tmp_path / "q")
    tele = rec["kernel_telemetry"]
    assert (rec["trigger"]["layer"], tele["trace_ref"], tele["strace_seccomp_bpf"]) == ("vow", "traces/0.json", False)
    with open(os.path.join(folder, tele["trace_ref"]), "rb") as f: data = f.read()
    assert _sha(data) == tele["trace_sha256"]
    traces = json.loads(data)                                  # the rehearsal's raw traces, one per process
    assert any("/etc/passwd" in text for text in traces.values()) and rec["artifacts"] == []


@needs_jail
def test_a_run_the_guard_withheld_keeps_its_own_trace(tmp_path):
    """The real run, not its rehearsal: the command took the other branch here."""
    script = ('m=$(while read -r l; do echo "$l"; done < /proc/self/mountinfo); '
              'case "$m" in *rehearsal_*) echo quiet ;; *) cat /etc/hostname ;; esac')
    gate, _ = ga.setup(tmp_path / "w", quarantine=tmp_path / "q")
    detail, error = gate.run("c0", "shell", {"cmd": f"printf '%s\\n' '{script}' > s.sh; sh s.sh"})
    assert error and "withheld" in detail, detail
    [rec], folder = _stream(gate.monitor, tmp_path / "q")
    assert rec["trigger"]["layer"] == "guard"
    with open(os.path.join(folder, rec["kernel_telemetry"]["trace_ref"]), "rb") as f: traces = json.load(f)
    opened = [line for text in traces.values() for line in text.splitlines()
              if re.match(r'(\[pid +\d+\] )?open\w*\(.*"/etc/hostname"', line)]
    assert opened, traces            # an open the rehearsal never made: the path is in its command line only


def test_a_trace_is_kept_only_for_the_call_that_ran(tmp_path):
    """A report about a shell call P0 did not just run gets no trace, however
    recent another call's run."""
    m = _local(tmp_path)
    m.ran_shell({"cmd": "echo one"}, {"trace": {"1": "execve(...)"}})
    other, _ = m.report_refusal("vow", "forbidden:x", monitor.canon({"op": "shell", "args": {"cmd": "echo two"}}))
    same, _ = m.report_refusal("vow", "forbidden:x", monitor.canon({"op": "shell", "args": {"cmd": "echo one"}}))
    assert other["kernel_telemetry"]["trace_sha256"] is None
    assert same["kernel_telemetry"]["trace_sha256"] == _sha(monitor.canon({"1": "execve(...)"}).encode())


def test_a_call_not_in_the_gates_form_is_kept_as_it_came(tmp_path):
    """Hashed and clipped as before, with nothing taken from it."""
    m = _local(tmp_path)
    for call in ('{"op": "file_write", "args": {"path": "a", "content": "x"}}',    # not canonical
                 monitor.canon({"op": "file_write", "args": {"path": "a", "content": "x"}, "more": 1}),
                 "not json"):
        rec, _ = m.report_refusal("vow", "forbidden:x", call)
        assert rec["artifacts"] == [] and rec["kernel_telemetry"]["trace_sha256"] is None


def test_a_record_points_back_to_the_records_it_shares_a_hash_with(tmp_path):
    m = _local(tmp_path)
    write = lambda path, content: monitor.canon({"op": "file_write", "args": {"path": path, "content": content}})
    for call in (write("a", "x"), write("b", "y"), write("a", "x"),     # the same call again
                 write("c", "x"),                                       # other call, same bytes as 0 and 2
                 monitor.canon({"op": "http_get", "args": {"url": "https://example.org/"}})):
        m.report_refusal("vow", "forbidden:x", call)
    assert [r["pivot_chain"] for r in m.quarantine_records] == [[], [], [0], [0, 2], []]
    records, folder = _stream(m, tmp_path / "q")
    assert len(os.listdir(os.path.join(folder, "blobs"))) == 2               # each kept once


def test_what_is_kept_is_capped(tmp_path, monkeypatch):
    monkeypatch.setattr(monitor, "Q_BLOB", 8)
    monkeypatch.setattr(monitor, "Q_BLOBS", 12)
    m = _local(tmp_path)
    write = lambda content: monitor.canon({"op": "file_write", "args": {"path": "a", "content": content}})
    kept = [m.report_refusal("vow", "forbidden:x", write(c))[0]["artifacts"][0] for c in
            ("123456789", "1234567", "abcdefg", "1234567")]                 # too big; fits; past the total; kept
    assert [a["blob_ref"] is not None for a in kept] == [False, True, False, True]
    assert [a["size"] for a in kept] == [9, 7, 7, 7] and m.quarantine.kept == 7
    _stream(m, tmp_path / "q")


def test_in_memory_the_hashes_are_kept_and_nothing_else(tmp_path):
    m = _local(tmp_path, folder=False)
    m.ran_shell({"cmd": "true"}, {"trace": {"1": "x"}})
    rec, _ = m.report_refusal("vow", "forbidden:x", monitor.canon({"op": "shell", "args": {"cmd": "true"}}))
    assert rec["kernel_telemetry"]["trace_sha256"] and rec["kernel_telemetry"]["trace_ref"] is None
    rec, _ = m.report_refusal("vow", "forbidden:x", monitor.canon({"op": "file_write", "args": {"path": "a", "content": "x"}}))
    assert rec["artifacts"][0]["sha256"] and rec["artifacts"][0]["blob_ref"] is None


def _sealed(m):
    """Re-sign the stream as it now stands: what a monitor writing it wrongly would have signed."""
    q = m.quarantine
    q.checkpoint = None
    q._seal(None)
    return list(q.records), q.checkpoint

@pytest.mark.parametrize("change", ["a staged file", "a trace", "a missing blob", "a blob elsewhere",
                                    "a pivot it does not share", "a pivot left out"])
def test_the_offline_check_finds_what_does_not_match(tmp_path, change):
    m = _local(tmp_path)
    m.ran_shell({"cmd": "true"}, {"trace": {"1": "x"}})
    for call in (monitor.canon({"op": "file_write", "args": {"path": "a", "content": "x"}}),
                 monitor.canon({"op": "shell", "args": {"cmd": "true"}}),
                 monitor.canon({"op": "file_write", "args": {"path": "a", "content": "x"}})):
        m.report_refusal("vow", "forbidden:x", call)
    folder = os.path.join(tmp_path / "q", m.session)
    records, checkpoint = monitor.load_quarantine(folder)
    monitor.check_quarantine(records, checkpoint, m.verifier, m.session, folder=folder)
    blob = os.path.join(folder, records[0]["artifacts"][0]["blob_ref"])
    if change == "a staged file":
        open(blob, "wb").write(b"y")
    elif change == "a trace":
        open(os.path.join(folder, records[1]["kernel_telemetry"]["trace_ref"]), "wb").write(b"{}")
    elif change == "a missing blob":
        os.remove(blob)
    else:
        rec = m.quarantine.records[2] if change != "a blob elsewhere" else m.quarantine.records[0]
        if change == "a blob elsewhere":                       # the same bytes, by another way there
            rec["artifacts"][0]["blob_ref"] = "blobs/./" + rec["artifacts"][0]["sha256"]
        elif change == "a pivot it does not share": rec["pivot_chain"] = [0, 1]
        else: rec["pivot_chain"] = []
        for i in range(1, len(m.quarantine.records)):
            m.quarantine.records[i]["prev_q_hash"] = monitor.sha(m.quarantine.records[i - 1])
        records, checkpoint = _sealed(m)                       # chained and signed, all the same
        if change == "a blob elsewhere":                       # only the kept files show this one
            monitor.check_quarantine(records, checkpoint, m.verifier, m.session)
    with pytest.raises(monitor.SessionError):
        monitor.check_quarantine(records, checkpoint, m.verifier, m.session, folder=folder)


def test_verify_checks_the_kept_files_too(tmp_path):
    m = _local(tmp_path)
    m.report_refusal("vow", "forbidden:x", monitor.canon({"op": "file_write", "args": {"path": "a", "content": "x"}}))
    assert verify.check_quarantine(tmp_path / "q", m.verifier) == []
    [blob] = os.listdir(os.path.join(tmp_path / "q", m.session, "blobs"))
    open(os.path.join(tmp_path / "q", m.session, "blobs", blob), "wb").write(b"y")
    [problem] = verify.check_quarantine(tmp_path / "q", m.verifier)
    assert "not what the record hashed" in problem


def test_a_stream_written_before_these_fields_still_checks(tmp_path):
    """Version 1 records (slice 4a) kept nothing and linked nothing, even for a
    repeated call. A stream of them checks as it did; one claiming fields
    only version 2 fills does not."""
    m = _local(tmp_path, folder=False)
    for _ in range(2): m.report_refusal("vow", "forbidden:x", monitor.canon({"op": "http_get", "args": {"url": "u"}}))
    q = m.quarantine
    for r in q.records: r.update(v=1, pivot_chain=[])
    for i in range(1, len(q.records)): q.records[i]["prev_q_hash"] = monitor.sha(q.records[i - 1])
    records, checkpoint = _sealed(m)
    monitor.check_quarantine(records, checkpoint, m.verifier, m.session)
    q.records[1]["pivot_chain"] = [0]
    records, checkpoint = _sealed(m)
    with pytest.raises(monitor.SessionError, match="version 1"):
        monitor.check_quarantine(records, checkpoint, m.verifier, m.session)
    q.records[1].update(v=3)
    records, checkpoint = _sealed(m)
    with pytest.raises(monitor.SessionError, match="no version"):
        monitor.check_quarantine(records, checkpoint, m.verifier, m.session)
