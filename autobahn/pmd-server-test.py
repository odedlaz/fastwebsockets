#!/usr/bin/env python3
"""Server-role Autobahn driver for the fastwebsockets permessage-deflate lane.

Replaces autobahn/server-test.js, which needs Deno and prints only an aggregate.
Every test runs inside the digest-pinned tester image; this drives it and grades
the report.

Both ends of the verdict are bound to committed artifacts. Neither the spec nor
the example is overridable: exact case IDs prove which cases ran, never that the
tester reached the binary this run built. A spec with the same 12/13 population
pointed at some other compliant server produces 216 OK rows that would otherwise
be attributed to our tip.

Grading is one function and the controls call it. Loading the report is a second
function and the controls call that too -- a control that hands grade() a dict it
assembled itself exercises no loader branch, so it cannot speak for the missing,
empty, malformed or wrong-agent paths.

Importing this module has no side effect. Cleanup is installed by main(), owns
only what this process created under a name unique to its pid, and runs on
normal exit, on SIGINT and on SIGTERM -- atexit alone does not survive a signal.
"""
import atexit
import hashlib
import json
import os
import pathlib
import shutil
import signal
import socket
import subprocess
import sys
import time

IMAGE = ("crossbario/autobahn-testsuite:latest@sha256:"
         "519915fb568b04c9383f70a1c405ae3ff44ab9e35835b085239c258b6fac3074")
AUTOBAHN = pathlib.Path(__file__).resolve().parent
WORKTREE = AUTOBAHN.parent
EXAMPLE = "echo_server_pmd"
SPEC = AUTOBAHN / "fuzzingclient_pmd.json"
# The expected manifest digest lives beside the spec so the two can only move in
# the same commit. As a constant in this file, changing the spec would make the
# driver refuse and the tempting repair -- bumping the constant -- re-blesses
# whatever the new derivation produced, at the moment the oracle should be loudest.
ORACLE = AUTOBAHN / "fuzzingclient_pmd.oracle.json"
REPORT = AUTOBAHN / "reports" / "servers-pmd" / "index.json"
MANIFEST = AUTOBAHN / "reports" / "pmd-expected-ids.txt"
AGENT = "fastwebsockets"
PORT = 8080
# Unique per process: the plain lane, the Makefile and server-test.js all use the
# name `fuzzingserver`, so a fixed name here force-removes their container.
CONTAINER = "pmd-autobahn-%d" % os.getpid()

EXPECT_URL = "ws://localhost:8080"
EXPECT_OUTDIR = "./reports/servers-pmd"
EXPECT_CASES = ["12.*", "13.*"]
EXPECT_G12, EXPECT_G13 = 90, 126
EXPECT_MANIFEST_LINES, EXPECT_MANIFEST_BYTES = 216, 1620
# SHA-256 of the empty string. Not a mismatch -- the tell that a hashing step read
# nothing at all, which is how an instrument agrees with itself and passes.
EMPTY_SHA = ("e3b0c44298fc1c149afbf4c8996fb92427ae41e464"
             "9b934ca495991b7852b855")
GRADED_OK = "OK"

# Comfortably above the measured ~4 min emulated run for this 216-case spec. A
# slow run is not a hang; an unbounded one is indistinguishable from a wedge.
RUN_TIMEOUT_S = 30 * 60
# Cleanup also runs from a signal handler, where an unbounded Docker call holds
# the process open past the signal it exists to honour.
CLEANUP_TIMEOUT_S = 60
# Diagnostics are retained, so they are bounded at the source: an unbounded
# capture of a 30-minute run is held in the process that has to survive it.
DIAG_TAIL_BYTES = 8192


class DriverError(Exception):
    """A failure the driver detected, as opposed to one it graded."""


# ---------------------------------------------------------------- subprocesses

def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def probe(cmd, what):
    """Return stdout for a probe that must succeed.

    An unchecked probe returns empty stdout on failure, and every caller here
    reads empty as a benign state: no tip, clean tree, no such container. Those
    are answers; a failed probe is the absence of one.
    """
    proc = run(cmd)
    if proc.returncode != 0:
        raise DriverError("%s: probe exited %d\n  cmd: %s\n  stderr: %s"
                          % (what, proc.returncode, " ".join(cmd),
                             proc.stderr.strip()[:500]))
    return proc.stdout


def sha256_file(path):
    return hashlib.sha256(pathlib.Path(path).read_bytes()).hexdigest()


def tail_bytes(path, limit=DIAG_TAIL_BYTES):
    """The last `limit` bytes of a diagnostic stream, decoded leniently.

    Bounding at the read rather than the write keeps the whole stream on disk
    for the archive while what the envelope and the console carry stays fixed.
    """
    if not pathlib.Path(path).exists():
        return ""
    with pathlib.Path(path).open("rb") as handle:
        handle.seek(0, os.SEEK_END)
        start = max(0, handle.tell() - limit)
        handle.seek(start)
        return handle.read().decode("utf-8", "replace")


# ------------------------------------------------------------------- ownership

# A container's name is free from the instant the container exits, so a name
# owns nothing: whoever takes it next inherits our `docker rm -f`. The id names
# one object for its whole life, and is recorded only once creation returns it.
_owned = {"container_id": None, "server": None, "stage": None}
_cleanup_failures = []


def cleanup():
    """Remove only what this process created. Idempotent; safe to call twice."""
    server = _owned.get("server")
    if server is not None and server.poll() is None:
        server.terminate()
        try:
            server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait(timeout=10)
    cid = _owned.get("container_id")
    if not cid:
        return
    try:
        removed = run(["docker", "rm", "-f", cid], timeout=CLEANUP_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        _cleanup_failures.append("docker rm -f %s exceeded %ds"
                                 % (cid[:12], CLEANUP_TIMEOUT_S))
        return
    if removed.returncode != 0:
        _cleanup_failures.append(
            "docker rm -f %s exited %d: %s"
            % (cid[:12], removed.returncode, removed.stderr.strip()[:300]))
        return
    # `docker rm -f` exits 0 for an id it never found, so its status answers
    # "did the CLI run", not "is the container gone". Only a probe answers the
    # second, and this is the one caller that knows which id to ask about.
    try:
        left = run(["docker", "ps", "-a", "--filter", "id=%s" % cid,
                    "--format", "{{.ID}}"], timeout=CLEANUP_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        _cleanup_failures.append("absence probe for %s exceeded %ds"
                                 % (cid[:12], CLEANUP_TIMEOUT_S))
        return
    if left.returncode != 0:
        _cleanup_failures.append(
            "absence probe for %s exited %d: %s"
            % (cid[:12], left.returncode, left.stderr.strip()[:300]))
        return
    if left.stdout.strip():
        _cleanup_failures.append("container %s survived its removal"
                                 % cid[:12])
        return
    _owned["container_id"] = None


def drop_stage():
    """Remove the run's staging directory, reporting a failure rather than
    swallowing it: it holds the spec bytes the run was graded against.

    Registered separately from `cleanup` and, by atexit's LIFO order, after it:
    the staged streams have to outlive the processes writing them and the copy
    that retains them with the report.
    """
    stage = _owned.get("stage")
    if stage is None or not stage.exists():
        return
    try:
        shutil.rmtree(stage)
    except OSError as exc:
        _cleanup_failures.append("stage %s: %s" % (stage, exc))
        return
    _owned["stage"] = None


def _on_signal(signum, _frame):
    cleanup()
    for failure in _cleanup_failures:
        print("cleanup: " + failure)
    # 128+n is the shell's convention for death by signal; preserve it rather
    # than reporting a clean exit for a run that was killed.
    sys.exit(128 + signum)


def install_cleanup():
    """Called by main(), never at import: loading this file must not touch Docker."""
    atexit.register(drop_stage)
    atexit.register(cleanup)
    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)


def create_container(flags, command, what):
    """Create a container, then own its id -- in that order.

    Nothing is owned before it exists, and what is owned is the id rather than
    the name. Neither call passes `--rm`, so the id stays valid until cleanup
    removes it; under `--rm` the name comes free at container exit and whoever
    takes it next inherits our removal.
    """
    created = run(["docker", "create"] + flags + [IMAGE] + command)
    if created.returncode != 0:
        raise DriverError("%s: docker create exited %d: %s"
                          % (what, created.returncode,
                             created.stderr.strip()[:500]))
    cid = created.stdout.strip()
    if not cid:
        raise DriverError("%s: docker create returned no container id" % what)
    _owned["container_id"] = cid
    return cid


# ------------------------------------------------------------------ the oracle

def stage_spec(stage_dir):
    """Copy the committed spec once; everything downstream reads that copy.

    The contract check, the digest, the manifest enumeration and the tester's
    own mount all consume these bytes. Re-reading SPEC at each step would let a
    tree move between any two of them validate one file and run another.
    """
    if not SPEC.exists():
        raise DriverError("no committed spec at %s" % SPEC)
    spec_bytes = SPEC.read_bytes()
    digest = hashlib.sha256(spec_bytes).hexdigest()
    staged = stage_dir / "fuzzingclient.json"
    staged.write_bytes(spec_bytes)
    staged_digest = sha256_file(staged)
    if staged_digest != digest:
        raise DriverError("staged spec hashes %s, source %s"
                          % (staged_digest, digest))
    return staged, spec_bytes, digest


def read_spec(spec_bytes):
    """Validate the staged spec's execution contract."""
    spec = json.loads(spec_bytes)
    servers = spec.get("servers") or []
    if len(servers) != 1:
        raise DriverError("spec must name exactly one server, found %d"
                          % len(servers))
    got = (servers[0].get("agent"), servers[0].get("url"),
           spec.get("outdir"), spec.get("cases"),
           spec.get("exclude-cases"), spec.get("exclude-agent-cases"))
    want = (AGENT, EXPECT_URL, EXPECT_OUTDIR, EXPECT_CASES, [], {})
    if got != want:
        raise DriverError(
            "spec does not match this lane's contract\n  got:  %r\n  want: %r"
            % (got, want))
    print("spec contract: agent %s, url %s, outdir %s, cases %s, no exclusions"
          % (AGENT, EXPECT_URL, EXPECT_OUTDIR, ",".join(EXPECT_CASES)))


def freeze_manifest(staged_spec):
    """Ordered expected-ID manifest, read from the image and checksummed.

    Uses `CaseSet.parseSpecCases`, the same selection `wstest` runs, so the
    manifest reflects the spec actually being graded rather than the catalogue.
    """
    script = (
        "import json\n"
        "from autobahntestsuite.caseset import CaseSet\n"
        "from autobahntestsuite.case import Cases, CaseCategories, "
        "CaseSubCategories\n"
        "spec = json.load(open('/spec.json'))\n"
        "cs = CaseSet('fuzzing', 'Case', Cases, CaseCategories, "
        "CaseSubCategories)\n"
        "print('\\n'.join(cs.parseSpecCases(spec)))\n"
    )
    out = probe(["docker", "run", "--rm", "--network", "none",
                 "-v", "%s:/spec.json:ro" % staged_spec,
                 "--entrypoint", "python2", IMAGE, "-c", script],
                "manifest: image enumeration")
    ids = [ln.strip() for ln in out.splitlines() if ln.strip()]
    # Hash the bytes actually written, trailing newline included, so a plain
    # `shasum -a 256` on the manifest file reproduces this digest.
    blob = "\n".join(ids) + "\n"
    if len(ids) != EXPECT_MANIFEST_LINES or len(blob) != EXPECT_MANIFEST_BYTES:
        raise DriverError("manifest: %d lines / %d bytes, expected %d / %d"
                          % (len(ids), len(blob), EXPECT_MANIFEST_LINES,
                             EXPECT_MANIFEST_BYTES))
    digest = hashlib.sha256(blob.encode()).hexdigest()
    if digest == EMPTY_SHA:
        raise DriverError("manifest: digest is the empty-string SHA -- the "
                          "hashing step read nothing")
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(blob)
    written = sha256_file(MANIFEST)
    if written != digest:
        raise DriverError("manifest: written file hashes %s, in-memory %s"
                          % (written, digest))

    g12 = [i for i in ids if i.split(".")[0] == "12"]
    g13 = [i for i in ids if i.split(".")[0] == "13"]
    if (len(g12), len(g13)) != (EXPECT_G12, EXPECT_G13):
        raise DriverError("manifest: deflate population %d+%d != required %d+%d"
                          % (len(g12), len(g13), EXPECT_G12, EXPECT_G13))
    if len(set(ids)) != len(ids):
        raise DriverError("manifest: image catalog contains duplicate ids")
    print("expected-id manifest frozen: %d ids, sha256 %s" % (len(ids), digest))
    print("  groups: %d in 12.*, %d in 13.*" % (len(g12), len(g13)))
    return ids, digest


def check_oracle(manifest_digest, spec_digest, manifest_ids):
    """Compare the derived manifest to the committed expectation.

    The manifest is a function of (image, spec). Retaining its digest in the
    envelope records what happened; only comparing it can reject a substitution,
    so a mismatch has to say which of the two inputs moved.
    """
    if not ORACLE.exists():
        raise DriverError("no committed oracle at %s" % ORACLE)
    want = json.loads(ORACLE.read_text())
    missing = [key for key in ("image", "manifest_ids", "manifest_sha256",
                               "spec_sha256") if key not in want]
    if missing:
        raise DriverError("oracle %s is missing %s"
                          % (ORACLE.name, ", ".join(missing)))
    if manifest_digest == want["manifest_sha256"]:
        # A matching output is not agreement if the inputs it was recorded
        # against have since moved: the file would go stale silently, still
        # reporting a match, which is the failure it exists to prevent.
        stale = []
        if want["image"] != IMAGE:
            stale.append("image %s -> %s" % (want["image"], IMAGE))
        if want["spec_sha256"] != spec_digest:
            stale.append("spec %s -> %s" % (want["spec_sha256"][:16],
                                            spec_digest[:16]))
        if want["manifest_ids"] != manifest_ids:
            stale.append("id count %r -> %d" % (want["manifest_ids"],
                                                manifest_ids))
        if stale:
            raise DriverError(
                "oracle %s carries the derived digest but not the inputs it "
                "was derived from: %s" % (ORACLE.name, "; ".join(stale)))
        print("manifest oracle: %s agrees on image, spec, id count and digest"
              % ORACLE.name)
        return
    moved = []
    if spec_digest != want["spec_sha256"]:
        moved.append("the spec (%s -> %s)" % (want["spec_sha256"][:16],
                                              spec_digest[:16]))
    if IMAGE != want["image"]:
        moved.append("the image (%s -> %s)" % (want["image"], IMAGE))
    raise DriverError(
        "manifest digest %s != committed %s\n  what moved: %s"
        % (manifest_digest, want["manifest_sha256"],
           "; ".join(moved) or "neither the spec nor the image -- the tester "
           "image resolved a different case set for identical inputs"))


# ----------------------------------------------------------- loading & grading

def load_report(path):
    """Read one Autobahn index into {case id: (behavior, behaviorClose)}.

    Both outcome fields are carried and neither is defaulted. Defaulting the
    close field would make the close gate vacuous for exactly the reports that
    omit it, which are the ones worth failing.
    """
    path = pathlib.Path(path)
    if not path.exists():
        raise DriverError("no report at %s -- nothing to grade" % path)
    raw = path.read_text()
    if not raw.strip():
        raise DriverError("report at %s is zero bytes" % path)
    try:
        index = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise DriverError("report at %s is not parseable JSON: %s" % (path, exc))
    if AGENT not in index:
        raise DriverError("report has no %r agent; keys=%s"
                          % (AGENT, sorted(index)))
    entries = {}
    for cid, outcome in index[AGENT].items():
        missing = [f for f in ("behavior", "behaviorClose") if f not in outcome]
        if missing:
            raise DriverError("case %s is missing %s" % (cid, ", ".join(missing)))
        entries[cid] = (outcome["behavior"], outcome["behaviorClose"])
    return entries


def grade(entries, manifest):
    """Return (ok, lines). `entries` maps case id -> (behavior, behaviorClose)."""
    out, problems = [], []
    expected = set(manifest)

    if not entries:
        return False, ["FAIL: report contains no entries at all"]

    got = set(entries)
    missing, extra = sorted(expected - got), sorted(got - expected)
    if missing or extra:
        problems.append(
            "key set differs from the frozen manifest: %d missing, %d unexpected"
            % (len(missing), len(extra)))

    hist = {}
    for behavior, close in entries.values():
        key = behavior if behavior == close else "%s/%s" % (behavior, close)
        hist[key] = hist.get(key, 0) + 1
    out.append("total entries: %d (manifest %d)" % (len(entries), len(expected)))
    out.append("histogram (behavior[/behaviorClose when they differ]): "
               + ", ".join("%s=%d" % kv for kv in sorted(hist.items())))
    if missing:
        out.append("missing ids (first 10): " + ", ".join(missing[:10]))
    if extra:
        out.append("unexpected ids (first 10): " + ", ".join(extra[:10]))

    # Every graded case is a deflate case: this spec selects only 12.* and 13.*,
    # and the key set is pinned to the manifest above.
    bad_behavior = sorted((k, v[0]) for k, v in entries.items()
                          if k in expected and v[0] != GRADED_OK)
    bad_close = sorted((k, v[1]) for k, v in entries.items()
                       if k in expected and v[1] != GRADED_OK)
    if bad_behavior:
        problems.append("%d case(s) whose behavior is not literal OK"
                        % len(bad_behavior))
    if bad_close:
        problems.append("%d case(s) whose behaviorClose is not literal OK"
                        % len(bad_close))
    for label, rows in (("behavior", bad_behavior), ("behaviorClose", bad_close)):
        if rows:
            out.append("")
            out.append("non-OK %s, every one:" % label)
            out.extend("  %s -> %s" % kv for kv in rows)
    if problems:
        out.append("")
        out.extend("FAIL: " + p for p in problems)
    return (not problems), out


# -------------------------------------------------------------------- controls

def canonical_fixture(manifest):
    """The green fixture the one-axis mutants are derived from.

    Every row is stipulated: this spec grades only deflate cases and no deflate
    run predates this driver, so there is no measured behaviour to source. The
    fixture proves the grader can return green, nothing about the subject.
    """
    return {i: (GRADED_OK, GRADED_OK) for i in manifest}


def _tmp_report(tmpdir, name, text):
    path = pathlib.Path(tmpdir) / name
    path.write_text(text)
    return path


def _loader_row(row, label, path, want_fragment):
    """Run the real loader against a bad report; require its own distinct error."""
    try:
        load_report(path)
    except DriverError as exc:
        distinct = want_fragment in str(exc)
        print("  [%d] %-24s -> FAIL(correct); distinct message: %s"
              % (row, label, distinct))
        return distinct
    print("  [%d] %-24s -> PASS(WRONG); the loader accepted it" % (row, label))
    return False


def selftest(manifest):
    print("=== driver self-test ===")
    failures = []
    good = canonical_fixture(manifest)

    # 0. The green control. Without it the negatives below are all satisfied by
    #    a grader that fails everything.
    ok, lines = grade(good, manifest)
    shape = len(good) == len(manifest)
    print("  [0] canonical %d fixture      -> %s; shape: %s"
          % (len(manifest), "PASS(correct)" if ok else "FAIL(WRONG)", shape))
    print("      rows with a measured behaviour: 0; stipulated OK: %d"
          % len(manifest))
    if not ok or not shape:
        failures.append("canonical fixture did not grade green")
        for ln in lines:
            print("      " + ln)

    # 1-4: one-axis mutants of that fixture. Each names the gate that fired and
    # the gate that stayed quiet, so a row cannot pass by failing everything.
    mutant = dict(good)
    mutant["13.7.18"] = ("FAILED", GRADED_OK)
    ok, lines = grade(mutant, manifest)
    named = any("13.7.18" in ln for ln in lines)
    quiet = not any("key set differs" in ln for ln in lines)
    print("  [1] one behavior FAILED       -> %s; id printed: %s; key-set quiet: %s"
          % ("FAIL(correct)" if not ok else "PASS(WRONG)", named, quiet))
    if ok or not named or not quiet:
        failures.append("behavior gate did not fire cleanly")

    # 2. The close field's own known-positive. Content passes, close does not:
    #    the exact report shape that graded green before this gate existed.
    mutant = dict(good)
    mutant["12.1.1"] = (GRADED_OK, "FAILED")
    ok, lines = grade(mutant, manifest)
    named = any("12.1.1" in ln for ln in lines)
    behavior_quiet = not any("behavior is not literal OK" in ln for ln in lines)
    print("  [2] one behaviorClose FAILED  -> %s; id printed: %s; behavior quiet: %s"
          % ("FAIL(correct)" if not ok else "PASS(WRONG)", named, behavior_quiet))
    if ok or not named or not behavior_quiet:
        failures.append("behaviorClose gate did not fire cleanly")

    mutant = dict(good)
    del mutant["13.7.18"]
    ok, lines = grade(mutant, manifest)
    gated = any("key set differs" in ln for ln in lines)
    behavior_quiet = not any("not literal OK" in ln for ln in lines)
    print("  [3] one id deleted (%d)      -> %s; key-set fired: %s; behaviour quiet: %s"
          % (len(mutant), "FAIL(correct)" if not ok else "PASS(WRONG)", gated,
             behavior_quiet))
    if ok or not gated or not behavior_quiet:
        failures.append("key-set gate did not fire cleanly on a deletion")

    mutant = dict(good)
    del mutant["13.7.18"]
    mutant["13.7.99"] = (GRADED_OK, GRADED_OK)
    ok, lines = grade(mutant, manifest)
    saw_both = (any("unexpected ids" in ln for ln in lines)
                and any("missing ids" in ln for ln in lines))
    print("  [4] id substituted (%d)      -> %s; both sides named: %s"
          % (len(mutant), "FAIL(correct)" if not ok else "PASS(WRONG)", saw_both))
    if ok or not saw_both:
        failures.append("id substitution was invisible to the grader")

    # 5-8: the loader's own failure branches. grade({}) reaches none of these --
    # it starts from a dict, which is downstream of every one of them.
    tmp = pathlib.Path(AUTOBAHN) / ".selftest-reports"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    try:
        rows = [
            (5, "report missing", tmp / "absent.json", "nothing to grade"),
            (6, "report zero bytes", _tmp_report(tmp, "empty.json", ""), "zero bytes"),
            (7, "report malformed JSON", _tmp_report(tmp, "bad.json", "{nope"),
             "not parseable JSON"),
            (8, "report wrong agent",
             _tmp_report(tmp, "agent.json", '{"someone-else": {}}'),
             "no %r agent" % AGENT),
        ]
        for row, label, path, fragment in rows:
            if not _loader_row(row, label, path, fragment):
                failures.append("loader row %d (%s) did not fail distinctly"
                                % (row, label))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # 9. The bound itself. An unpinned image can time out during its own pull,
    #    which reports a passing row without a container ever having run -- so
    #    require the container to reach `running` before the wait is timed.
    if not _timeout_row():
        failures.append("timeout bound did not fire against a running container")

    if failures:
        print("\ndriver self-test FAILED:")
        for f in failures:
            print("  - " + f)
        raise DriverError("self-test failed")
    print("  all controls behaved as required\n")


def _timeout_row():
    name = "%s-timeout-control" % CONTAINER
    # The already-pinned tester image, so the control adds no unpinned input.
    cid = create_container(["--name", name, "--network", "none",
                            "--entrypoint", "sleep"], ["60"], "row 9")
    proc = subprocess.Popen(["docker", "start", "--attach", cid],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    running = False
    for _ in range(150):
        state = run(["docker", "inspect", "-f", "{{.State.Running}}", cid])
        if state.returncode == 0 and state.stdout.strip() == "true":
            running = True
            break
        time.sleep(0.2)
    hit = False
    if running:
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            hit = True
    failures_before = len(_cleanup_failures)
    cleanup()
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
    # Checked, and by id: an unchecked probe reports the same empty stdout for
    # "no such container" as for a Docker that failed to answer at all.
    left = probe(["docker", "ps", "-a", "--filter", "id=%s" % cid,
                  "--format", "{{.ID}}"], "row 9: absence").strip()
    failures = _cleanup_failures[failures_before:]
    removed = not left and not failures
    print("  [9] wall bound              -> %s; container reached running: %s; "
          "removed after: %s"
          % ("FAIL(correct)" if hit else "PASS(WRONG)", running, removed))
    for failure in failures:
        print("      cleanup failure: " + failure)
    return hit and running and removed


# ------------------------------------------------------------------------ main

def port_free(port=PORT):
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", port)) != 0


def git_state(label):
    head = probe(["git", "-C", str(WORKTREE), "rev-parse", "HEAD"],
                 "%s: rev-parse" % label).strip()
    dirty = probe(["git", "-C", str(WORKTREE), "status", "--porcelain"],
                  "%s: status" % label)
    if not head:
        raise DriverError("%s: rev-parse returned an empty tip" % label)
    return head, dirty


def require_same_tip(label, head0):
    head, dirty = git_state(label)
    if head != head0:
        raise DriverError("%s: tip moved %s -> %s mid-run" % (label, head0, head))
    if dirty.strip():
        raise DriverError("%s: worktree went dirty mid-run:\n%s" % (label, dirty))
    print("tip %s at %s: unchanged and clean" % (head[:12], label))


def main():
    install_cleanup()
    selftest_only = "--selftest-only" in sys.argv

    head, dirty = None, ""
    if not selftest_only:
        # The tip is bound before any input is read. Validating the spec first
        # leaves a window in which a clean tree move has commit A's spec
        # checked and commit B's tip attributed to the run that follows.
        head, dirty = git_state("preflight")
        print("tip under test: %s" % head)
        if dirty.strip():
            raise DriverError("refusing to grade a dirty worktree -- a result has to "
                              "name a commit, and these files are in no commit:\n" + dirty)
        print("worktree: clean\n")

    stage = WORKTREE / "target" / CONTAINER
    stage.mkdir(parents=True, exist_ok=True)
    _owned["stage"] = stage
    staged_spec, spec_bytes, spec_digest = stage_spec(stage)
    read_spec(spec_bytes)
    print("example: %s (not overridable)\nspec:    %s\n  sha256 %s"
          % (EXAMPLE, SPEC, spec_digest))

    manifest, digest = freeze_manifest(staged_spec)
    check_oracle(digest, spec_digest, len(manifest))

    if selftest_only:
        selftest(manifest)
        return 0

    # Validation must not mutate Docker state: this refuses, it does not remove.
    existing = probe(["docker", "ps", "-a", "--filter", "name=%s" % CONTAINER,
                      "--format", "{{.Names}} {{.Status}}"],
                     "preflight: container").strip()
    if existing:
        raise DriverError("a container named %s already exists (%s)"
                          % (CONTAINER, existing))
    if not port_free():
        raise DriverError("port %d is already in use" % PORT)

    selftest(manifest)

    print("=== building release %s at this tip ===" % EXAMPLE)
    build = run(["cargo", "build", "--locked", "--release", "--example", EXAMPLE,
                 "--features", "upgrade,permessage-deflate"], cwd=str(WORKTREE))
    if build.returncode != 0:
        raise DriverError("build failed:\n" + build.stderr[-3000:])
    require_same_tip("after build", head)
    binary = WORKTREE / "target" / "release" / "examples" / EXAMPLE
    binary_digest = sha256_file(binary)
    print("binary: %s\n  sha256 %s" % (binary, binary_digest))

    if REPORT.parent.exists():
        shutil.rmtree(REPORT.parent)
    # To files, not DEVNULL: a run whose only account of a failure is "the
    # server died" discards the one stream that would say why.
    server_out, server_err = stage / "echo-server.out", stage / "echo-server.err"
    server_out_fh, server_err_fh = server_out.open("wb"), server_err.open("wb")
    server = subprocess.Popen([str(binary)], stdout=server_out_fh,
                              stderr=server_err_fh)
    _owned["server"] = server
    for _ in range(50):
        if not port_free():
            break
        time.sleep(0.2)
    else:
        raise DriverError("%s never bound port %d" % (EXAMPLE, PORT))
    print("%s listening (pid %d)\n" % (EXAMPLE, server.pid))

    print("=== tester (amd64 emulated, %d min bound) ===" % (RUN_TIMEOUT_S // 60))
    started = time.time()
    timed_out = False
    tester = None
    tester_out, tester_err = stage / "tester.out", stage / "tester.err"
    cid = create_container(
        ["--name", CONTAINER,
         "-v", "%s:/fuzzingclient.json:ro" % staged_spec,
         "-v", "%s/reports:/reports" % AUTOBAHN,
         "--net=host"],
        ["wstest", "-m", "fuzzingclient", "-s", "fuzzingclient.json"],
        "tester")
    try:
        with tester_out.open("wb") as out, tester_err.open("wb") as err:
            tester = subprocess.run(["docker", "start", "--attach", cid],
                                    cwd=str(AUTOBAHN), stdout=out, stderr=err,
                                    timeout=RUN_TIMEOUT_S)
        print("tester exit=%d, wall %.1f min"
              % (tester.returncode, (time.time() - started) / 60))
    except subprocess.TimeoutExpired:
        timed_out = True
        print("TIMEOUT: tester exceeded the %d-minute bound" % (RUN_TIMEOUT_S // 60))
    tester_err_tail = tail_bytes(tester_err)
    if tester_err_tail.strip():
        print("tester stderr (last %d bytes):\n%s"
              % (DIAG_TAIL_BYTES, tester_err_tail))
    require_same_tip("after tester", head)

    # Observe the server before cleanup terminates it: sampling afterwards can
    # only ever report a stopped process, which is not liveness evidence.
    server_alive = server.poll() is None
    print("\n=== cleanup ===")
    print("echo child alive before cleanup: %s" % server_alive)
    failures_before = len(_cleanup_failures)
    cleanup()
    server_out_fh.close()
    server_err_fh.close()
    left = probe(["docker", "ps", "-a", "--filter", "id=%s" % cid,
                  "--format", "{{.ID}}"], "cleanup: container").strip()
    free = port_free()
    cleanup_failures = _cleanup_failures[failures_before:]
    for failure in cleanup_failures:
        print("cleanup failure: " + failure)
    print("container remaining: %s" % (left or "none"))
    print("port %d free: %s" % (PORT, free))
    server_stopped = server.poll() is not None
    print("echo child stopped after cleanup: %s" % server_stopped)
    clean = (server_alive and server_stopped and (not left) and free
             and not cleanup_failures)
    if not clean:
        print("FAIL: the echo server died mid-run, or cleanup left a resource")
    require_same_tip("after cleanup", head)

    diagnostics = REPORT.parent / "diagnostics"
    diagnostics.mkdir(parents=True, exist_ok=True)
    for stream in (server_out, server_err, tester_out, tester_err):
        if stream.exists():
            shutil.copy2(stream, diagnostics / stream.name)
    print("diagnostics retained: %s" % diagnostics)

    print("\n=== grading (manifest sha256 %s) ===" % digest)
    if timed_out:
        raise DriverError("run timed out; not grading a partial report")
    entries = load_report(REPORT)
    ok, lines = grade(entries, manifest)
    for line in lines:
        print(line)
    print("\ntester exit: %d" % (tester.returncode if tester else -1))
    print("index completion: %d entries" % len(entries))
    # Read the final state before the verdict rather than beside it. Recorded
    # after the fact, an unequal tip or a dirty tree reaches the envelope as a
    # field nothing consulted, next to a GREEN the same envelope asserts.
    tip_after, dirty_after = git_state("envelope")
    tip_stable = tip_after == head
    clean_both = not dirty.strip() and not dirty_after.strip()
    if not tip_stable:
        print("FAIL: tip moved %s -> %s after cleanup" % (head, tip_after))
    if not clean_both:
        print("FAIL: worktree is dirty at the envelope:\n" + dirty_after)
    verdict = (ok and clean and tip_stable and clean_both
               and tester is not None and tester.returncode == 0)
    envelope = {
        "tip_before": head,
        "tip_after": tip_after,
        "tip_stable": tip_stable,
        "worktree_clean_before_and_after": clean_both,
        "example": EXAMPLE,
        "image": IMAGE,
        "spec": str(SPEC),
        "spec_sha256": spec_digest,
        "binary_sha256": binary_digest,
        "manifest_sha256": digest,
        "manifest_ids": len(manifest),
        "index_sha256": sha256_file(REPORT),
        "tester_exit": tester.returncode if tester else None,
        "wall_minutes": round((time.time() - started) / 60, 2),
        "entries": len(entries),
        "server_alive_before_cleanup": server_alive,
        "server_stopped_after_cleanup": server_stopped,
        "server_exit": server.returncode,
        "server_stdout_tail": tail_bytes(server_out),
        "server_stderr_tail": tail_bytes(server_err),
        "tester_stdout_tail": tail_bytes(tester_out),
        "tester_stderr_tail": tester_err_tail,
        "cleanup_failures": cleanup_failures,
        "cleanup_clean": clean,
        "verdict": "GREEN" if verdict else "NOT GREEN",
    }
    env_path = REPORT.parent / "run-envelope.json"
    env_path.write_text(json.dumps(envelope, indent=2, sort_keys=True) + "\n")
    print("run envelope: %s" % env_path)
    print("VERDICT: %s" % ("all preregistered deflate cases OK on both outcome "
                           "fields" if verdict else "NOT GREEN"))
    return 0 if verdict else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except DriverError as exc:
        sys.exit("FAIL: %s" % exc)
