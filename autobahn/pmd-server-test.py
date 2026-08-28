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


# ------------------------------------------------------------------- ownership

_owned = {"container": None, "server": None}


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
    name = _owned.get("container")
    if name:
        run(["docker", "rm", "-f", name])


def _on_signal(signum, _frame):
    cleanup()
    # 128+n is the shell's convention for death by signal; preserve it rather
    # than reporting a clean exit for a run that was killed.
    sys.exit(128 + signum)


def install_cleanup():
    """Called by main(), never at import: loading this file must not touch Docker."""
    atexit.register(cleanup)
    signal.signal(signal.SIGINT, _on_signal)
    signal.signal(signal.SIGTERM, _on_signal)


# ------------------------------------------------------------------ the oracle

def read_spec():
    """Validate the committed spec's execution contract, then return its text."""
    if not SPEC.exists():
        raise DriverError("no committed spec at %s" % SPEC)
    text = SPEC.read_text()
    spec = json.loads(text)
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
    return text


def freeze_manifest():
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
                 "-v", "%s:/spec.json:ro" % SPEC,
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


def check_oracle(manifest_digest, spec_digest):
    """Compare the derived manifest to the committed expectation.

    The manifest is a function of (image, spec). Retaining its digest in the
    envelope records what happened; only comparing it can reject a substitution,
    so a mismatch has to say which of the two inputs moved.
    """
    if not ORACLE.exists():
        raise DriverError("no committed oracle at %s" % ORACLE)
    want = json.loads(ORACLE.read_text())
    if manifest_digest == want["manifest_sha256"]:
        print("manifest oracle: matches %s" % ORACLE.name)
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
    proc = subprocess.Popen(
        ["docker", "run", "--name", name, "--rm", "--network", "none",
         "--entrypoint", "sleep", IMAGE, "60"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    _owned["container"] = name
    running = False
    for _ in range(150):
        state = run(["docker", "inspect", "-f", "{{.State.Running}}", name])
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
    cleanup()
    _owned["container"] = None
    try:
        proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill()
    left = run(["docker", "ps", "-a", "--filter", "name=%s" % name,
                "--format", "{{.Names}}"]).stdout.strip()
    print("  [9] wall bound              -> %s; container reached running: %s; "
          "removed after: %s"
          % ("FAIL(correct)" if hit else "PASS(WRONG)", running, not left))
    return hit and running and not left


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
    spec_text = read_spec()
    spec_digest = sha256_file(SPEC)
    print("example: %s (not overridable)\nspec:    %s\n  sha256 %s"
          % (EXAMPLE, SPEC, spec_digest))

    manifest, digest = freeze_manifest()
    check_oracle(digest, spec_digest)

    if "--selftest-only" in sys.argv:
        selftest(manifest)
        return 0

    head, dirty = git_state("preflight")
    print("tip under test: %s" % head)
    if dirty.strip():
        raise DriverError("refusing to grade a dirty worktree -- a result has to "
                          "name a commit, and these files are in no commit:\n" + dirty)
    print("worktree: clean\n")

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
    server = subprocess.Popen([str(binary)], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL)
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
    _owned["container"] = CONTAINER
    try:
        tester = run([
            "docker", "run", "--name", CONTAINER,
            "-v", "%s:/fuzzingclient.json:ro" % SPEC,
            "-v", "%s/reports:/reports" % AUTOBAHN,
            "--net=host", "--rm", IMAGE,
            "wstest", "-m", "fuzzingclient", "-s", "fuzzingclient.json",
        ], cwd=str(AUTOBAHN), timeout=RUN_TIMEOUT_S)
        print("tester exit=%d, wall %.1f min"
              % (tester.returncode, (time.time() - started) / 60))
        if tester.stderr.strip():
            print("tester stderr (tail):\n" + tester.stderr[-2000:])
    except subprocess.TimeoutExpired:
        timed_out = True
        print("TIMEOUT: tester exceeded the %d-minute bound" % (RUN_TIMEOUT_S // 60))
    require_same_tip("after tester", head)

    # Observe the server before cleanup terminates it: sampling afterwards can
    # only ever report a stopped process, which is not liveness evidence.
    server_alive = server.poll() is None
    print("\n=== cleanup ===")
    print("echo child alive before cleanup: %s" % server_alive)
    cleanup()
    _owned["container"] = None
    left = probe(["docker", "ps", "-a", "--filter", "name=%s" % CONTAINER,
                  "--format", "{{.Names}}"], "cleanup: container").strip()
    free = port_free()
    print("container remaining: %s" % (left or "none"))
    print("port %d free: %s" % (PORT, free))
    server_stopped = server.poll() is not None
    print("echo child stopped after cleanup: %s" % server_stopped)
    clean = server_alive and server_stopped and (not left) and free
    if not clean:
        print("FAIL: the echo server died mid-run, or cleanup left a resource")
    require_same_tip("after cleanup", head)

    print("\n=== grading (manifest sha256 %s) ===" % digest)
    if timed_out:
        raise DriverError("run timed out; not grading a partial report")
    entries = load_report(REPORT)
    ok, lines = grade(entries, manifest)
    for line in lines:
        print(line)
    print("\ntester exit: %d" % (tester.returncode if tester else -1))
    print("index completion: %d entries" % len(entries))
    verdict = ok and clean and tester is not None and tester.returncode == 0
    envelope = {
        "tip_before": head,
        "tip_after": git_state("envelope")[0],
        "worktree_clean_before_and_after": True,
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
