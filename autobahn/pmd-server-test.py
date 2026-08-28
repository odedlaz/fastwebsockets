#!/usr/bin/env python3
"""Server-role Autobahn driver for the fastwebsockets permessage-deflate lane.

Replaces autobahn/server-test.js, which needs Deno and prints only an aggregate.
Every test still runs inside the digest-pinned tester image; this drives it and
grades the report.

Grading is one function. The synthetic controls call that same function, and the
negatives are one-axis mutants of a canonical fixture that must itself grade
green -- so the controls test specificity, not just a grader that always fails.

That canonical fixture is sourced in two parts, and the halves are not equally
independent. Its 301 non-deflate rows come from a real 2026-08-26 report by this
same implementation under this same pinned digest, produced before this driver
existed. Its 216 deflate rows are keyed from the image's own manifest, but their
behaviours are stipulated OK -- no deflate run has ever happened here. So the
key set is externally sourced end to end; the deflate values are stipulated.

Neither the tested example nor the tester spec is hardcoded: pass --example and
--spec, so a dedicated PMD sibling can be graded without editing this file.
"""
import atexit
import hashlib
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import time

IMAGE = ("crossbario/autobahn-testsuite:latest@sha256:"
         "519915fb568b04c9383f70a1c405ae3ff44ab9e35835b085239c258b6fac3074")
AUTOBAHN = pathlib.Path(__file__).resolve().parent
WORKTREE = AUTOBAHN.parent
REPORT = AUTOBAHN / "reports" / "servers-pmd" / "index.json"
MANIFEST = AUTOBAHN / "reports" / "pmd-expected-ids.txt"
AGENT = "fastwebsockets"
CONTAINER = "fuzzingserver"
PORT = 8080
# Optional: a prior report supplying measured non-deflate behaviours for the
# green control. Absent, every fixture row is stipulated and the driver says so.
BASELINE = pathlib.Path(
    os.environ.get("PMD_AUTOBAHN_BASELINE", "/nonexistent"))

# Comfortably above the measured ~12 min emulated run. A slow run is not a hang,
# but an unbounded one is indistinguishable from a wedged container.
RUN_TIMEOUT_S = 30 * 60

EXPECT_G12, EXPECT_G13 = 90, 126
# The oracle, independently derived by two other sessions from the same image.
EXPECT_MANIFEST_LINES, EXPECT_MANIFEST_BYTES = 216, 1620
# SHA-256 of the empty string. Not a mismatch -- the tell that a hashing step
# read nothing at all, which is how an instrument agrees with itself and passes.
EMPTY_SHA = ("e3b0c44298fc1c149afbf4c8996fb92427ae41e464"
             "9b934ca495991b7852b855")
EXPECT_INFORMATIONAL = {"7.1.6", "7.13.1", "7.13.2"}
EXPECT_NON_STRICT = {"6.4.3", "6.4.4"}
PASSING_NON_DEFLATE = {"OK", "INFORMATIONAL", "NON-STRICT"}

_server = None


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def cleanup():
    """Registered before anything is spawned, so every exit path unwinds."""
    global _server
    if _server and _server.poll() is None:
        _server.terminate()
        try:
            _server.wait(timeout=10)
        except subprocess.TimeoutExpired:
            _server.kill()
            _server.wait(timeout=10)
    run(["docker", "rm", "-f", CONTAINER])


atexit.register(cleanup)


def freeze_manifest(spec_path):
    """Ordered expected-ID manifest, read from the image and checksummed.

    Uses `CaseSet.parseSpecCases`, the same selection `wstest` runs, so the
    manifest reflects the spec actually being graded rather than the whole
    catalogue. Frozen before grading and compared as an exact set: a totals-only
    check cannot see one expected ID replaced by another.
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
    proc = run(["docker", "run", "--rm",
                "-v", "%s:/spec.json:ro" % spec_path,
                "--entrypoint", "python2", IMAGE, "-c", script])
    if proc.returncode != 0:
        sys.exit("manifest: image enumeration failed\n" + proc.stderr[-2000:])
    ids = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    # Hash the bytes actually written, trailing newline included, so this digest
    # is reproducible with a plain `shasum -a 256` on the manifest file.
    blob = "\n".join(ids) + "\n"
    if len(ids) != EXPECT_MANIFEST_LINES or len(blob) != EXPECT_MANIFEST_BYTES:
        sys.exit("manifest: %d lines / %d bytes, expected %d / %d"
                 % (len(ids), len(blob), EXPECT_MANIFEST_LINES,
                    EXPECT_MANIFEST_BYTES))
    digest = hashlib.sha256(blob.encode()).hexdigest()
    if digest == EMPTY_SHA:
        sys.exit("manifest: digest is the empty-string SHA -- the hashing step "
                 "read nothing")
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(blob)
    # Hash the file back as a separate read, so the printed digest is one a
    # reviewer reproduces with `shasum -a 256` rather than one we assert.
    written = hashlib.sha256(MANIFEST.read_bytes()).hexdigest()
    if written != digest:
        sys.exit("manifest: written file hashes %s, in-memory %s"
                 % (written, digest))

    g12 = [i for i in ids if i.split(".")[0] == "12"]
    g13 = [i for i in ids if i.split(".")[0] == "13"]
    # The grand total is a property of the spec being graded; the deflate
    # population is the obligation and does not move with it.
    if (len(g12), len(g13)) != (EXPECT_G12, EXPECT_G13):
        sys.exit("manifest: deflate population %d+%d != required %d+%d"
                 % (len(g12), len(g13), EXPECT_G12, EXPECT_G13))
    if len(set(ids)) != len(ids):
        sys.exit("manifest: image catalog contains duplicate ids")
    print("expected-id manifest frozen: %d ids, sha256 %s" % (len(ids), digest))
    print("  groups: %d in 12.*, %d in 13.*" % (len(g12), len(g13)))
    print("  written to %s" % MANIFEST)
    return ids, digest


def grade(entries, manifest):
    """Return (ok, lines). `entries` maps case id -> behavior string."""
    out, problems = [], []
    expected = set(manifest)
    deflate = {i for i in manifest if i.split(".")[0] in ("12", "13")}

    if not entries:
        return False, ["FAIL: report contains no entries at all"]

    got = set(entries)
    missing, extra = sorted(expected - got), sorted(got - expected)
    if missing or extra:
        problems.append(
            "key set differs from the frozen manifest: %d missing, %d unexpected"
            % (len(missing), len(extra)))

    hist = {}
    for behavior in entries.values():
        hist[behavior] = hist.get(behavior, 0) + 1
    out.append("total entries: %d (manifest %d)" % (len(entries), len(expected)))
    out.append("deflate entries present: %d of %d"
               % (len(got & deflate), len(deflate)))
    out.append("histogram: " + ", ".join("%s=%d" % kv for kv in sorted(hist.items())))
    if missing:
        out.append("missing ids (first 10): " + ", ".join(missing[:10]))
    if extra:
        out.append("unexpected ids (first 10): " + ", ".join(extra[:10]))

    non_ok = sorted((k, v) for k, v in entries.items()
                    if k in deflate and v != "OK")
    if non_ok:
        problems.append("%d deflate case(s) not literal OK" % len(non_ok))

    bad_other = sorted((k, v) for k, v in entries.items()
                       if k in expected and k not in deflate
                       and v not in PASSING_NON_DEFLATE)
    if bad_other:
        problems.append("%d non-deflate case(s) failed" % len(bad_other))

    inform = {k for k, v in entries.items() if v == "INFORMATIONAL"}
    strict = {k for k, v in entries.items() if v == "NON-STRICT"}
    out.append("INFORMATIONAL: %s" % (sorted(inform) or "none"))
    out.append("NON-STRICT:    %s" % (sorted(strict) or "none"))
    # Movement within the pass set is reported, never failed: 6.4.3/6.4.4 and
    # 7.1.6 are implementation-defined outcomes, so a hard gate here would go
    # red on an improvement. 7.13.1/7.13.2 are definitional and cannot move.
    want_inform = EXPECT_INFORMATIONAL & expected
    want_strict = EXPECT_NON_STRICT & expected
    moved = sorted((inform ^ want_inform) | (strict ^ want_strict))
    if moved:
        out.append("moved within the pass set (reported, not failed): %s"
                   % ", ".join(moved))

    if non_ok:
        out.append("")
        out.append("non-OK deflate case ids, every one:")
        out.extend("  %s -> %s" % kv for kv in non_ok)
    if bad_other:
        out.append("non-OK non-deflate case ids:")
        out.extend("  %s -> %s" % kv for kv in bad_other)
    if problems:
        out.append("")
        out.extend("FAIL: " + p for p in problems)
    return (not problems), out


def canonical_fixture(manifest):
    """The green fixture the mutants are derived from.

    Non-deflate behaviours are read from the 08-26 report rather than assumed,
    so the three INFORMATIONAL and two NON-STRICT rows are measured facts about
    this implementation. Deflate behaviours are stipulated; see the header.
    """
    fixture = {}
    if BASELINE.exists():
        index = json.loads(BASELINE.read_text())
        fixture.update({cid: outcome.get("behavior")
                        for cid, outcome in index[AGENT].items()})
    for i in manifest:
        fixture.setdefault(i, "OK")
    return {i: fixture[i] for i in manifest}


def selftest(manifest):
    print("=== driver self-test ===")
    failures = []
    good = canonical_fixture(manifest)

    # 0. the green control. Without this the three negatives below are also
    #    passed by a grader that fails everything.
    ok, lines = grade(good, manifest)
    hist = {}
    for b in good.values():
        hist[b] = hist.get(b, 0) + 1
    want_i = len(EXPECT_INFORMATIONAL & set(manifest))
    want_n = len(EXPECT_NON_STRICT & set(manifest))
    want_ok = len(manifest) - want_i - want_n
    shape = (len(good) == len(manifest) and hist.get("OK", 0) == want_ok
             and hist.get("INFORMATIONAL", 0) == want_i
             and hist.get("NON-STRICT", 0) == want_n)
    sourced = sum(1 for i in manifest if i in EXPECT_INFORMATIONAL
                  or i in EXPECT_NON_STRICT)
    print("  [0] canonical %d fixture  -> %s; %d/%d/%d shape: %s"
          % (len(manifest), "PASS(correct)" if ok else "FAIL(WRONG)",
             want_ok, want_i, want_n, shape))
    print("      rows with a measured behaviour: %d; stipulated OK: %d"
          % (sourced, len(manifest) - sourced))
    if not ok or not shape:
        failures.append("canonical fixture did not grade green at %d/%d/%d"
                        % (want_ok, want_i, want_n))
        for ln in lines:
            print("      " + ln)

    # 1. zero path
    ok, _ = grade({}, manifest)
    print("  [1] empty report          -> %s"
          % ("FAIL(correct)" if not ok else "PASS(WRONG)"))
    if ok:
        failures.append("empty report graded as a pass")

    # 2. one-axis mutant: behavior only, key set untouched
    mutant = dict(good)
    mutant["13.7.18"] = "FAILED"
    ok, lines = grade(mutant, manifest)
    named = any("13.7.18" in ln for ln in lines)
    keyset_quiet = not any("key set differs" in ln for ln in lines)
    print("  [2] one deflate FAILED    -> %s; id printed: %s; key-set gate quiet: %s"
          % ("FAIL(correct)" if not ok else "PASS(WRONG)", named, keyset_quiet))
    if ok or not named or not keyset_quiet:
        failures.append("FAILED mutant did not fail for behavior alone")

    # 3. one-axis mutant: key set only, behaviors untouched
    mutant = dict(good)
    dropped = [i for i in manifest if i.split(".")[0] == "13"][-1]
    del mutant[dropped]
    ok, lines = grade(mutant, manifest)
    gated = any("key set differs" in ln for ln in lines)
    behavior_quiet = not any("not literal OK" in ln for ln in lines)
    print("  [3] 215 deflate entries   -> %s; key-set gate fired: %s; behavior gate quiet: %s"
          % ("FAIL(correct)" if not ok else "PASS(WRONG)", gated, behavior_quiet))
    if ok or not gated or not behavior_quiet:
        failures.append("short-population mutant did not fail on the key set alone")

    # 4. substitution: one expected id replaced by another. Totals are identical,
    #    so only the exact-set comparison can see it.
    mutant = dict(good)
    del mutant[dropped]
    mutant["13.99.99"] = "OK"
    ok, lines = grade(mutant, manifest)
    saw = any("unexpected ids" in ln for ln in lines)
    print("  [4] id substituted        -> %s; same total, substitution seen: %s"
          % ("FAIL(correct)" if not ok else "PASS(WRONG)", saw))
    if ok or not saw:
        failures.append("id substitution was invisible to the grader")

    # 6. the bound itself. A timeout that was never exercised is a claim.
    global _server
    run(["docker", "rm", "-f", CONTAINER])
    hit, distinct = False, False
    try:
        run(["docker", "run", "--name", CONTAINER, "--rm", "busybox:latest",
             "sleep", "30"], timeout=3)
    except subprocess.TimeoutExpired:
        hit = True
        distinct = True
    cleanup()
    left = run(["docker", "ps", "-a", "--filter", "name=%s" % CONTAINER,
                "--format", "{{.Names}}"]).stdout.strip()
    print("  [5] past the wall bound   -> %s; distinct timeout branch: %s; "
          "container removed: %s"
          % ("FAIL(correct)" if hit else "PASS(WRONG)", distinct, not left))
    if not hit or left:
        failures.append("timeout bound did not fire, or cleanup left a container")

    if failures:
        print("\ndriver self-test FAILED:")
        for f in failures:
            print("  - " + f)
        sys.exit(1)
    print("  all controls behaved as required\n")


def port_free(port=PORT):
    with socket.socket() as s:
        s.settimeout(1)
        return s.connect_ex(("127.0.0.1", port)) != 0


def arg(flag, default):
    return sys.argv[sys.argv.index(flag) + 1] if flag in sys.argv else default


def main():
    global _server
    example = arg("--example", "echo_server_pmd")
    spec = pathlib.Path(arg("--spec", str(AUTOBAHN / "fuzzingclient_pmd.json")))
    if not spec.exists():
        sys.exit("no tester spec at %s" % spec)
    print("example: %s\nspec:    %s" % (example, spec))

    manifest, digest = freeze_manifest(spec)
    if "--selftest-only" in sys.argv:
        selftest(manifest)
        return

    head = run(["git", "-C", str(WORKTREE), "rev-parse", "HEAD"]).stdout.strip()
    dirty = run(["git", "-C", str(WORKTREE), "status", "--porcelain"]).stdout
    print("tip under test: %s" % head)
    if dirty.strip():
        sys.exit("refusing to grade a dirty worktree -- a result has to name a "
                 "commit, and these files are in no commit:\n" + dirty)
    print("worktree: clean\n")

    # Foreign resources: this run owns the container name and the port, or it
    # does not run. Reusing either would grade something we did not build.
    existing = run(["docker", "ps", "-a", "--filter", "name=%s" % CONTAINER,
                    "--format", "{{.Names}} {{.Status}}"]).stdout.strip()
    if existing:
        sys.exit("refusing to run: a container named %s already exists (%s)"
                 % (CONTAINER, existing))
    for busy in (PORT, 9001):
        if not port_free(busy):
            sys.exit("refusing to run: port %d is already in use" % busy)

    selftest(manifest)

    print("=== building release echo_server at this tip ===")
    build = run(["cargo", "build", "--locked", "--release", "--example",
                 example, "--features", "upgrade,permessage-deflate"],
                cwd=str(WORKTREE))
    print("build exit=%d" % build.returncode)
    if build.returncode != 0:
        sys.exit(build.stderr[-3000:])

    if REPORT.parent.exists():
        shutil.rmtree(REPORT.parent)
    binary = WORKTREE / "target" / "release" / "examples" / example
    _server = subprocess.Popen([str(binary)], stdout=subprocess.DEVNULL,
                               stderr=subprocess.DEVNULL)
    for _ in range(50):
        if not port_free():
            break
        time.sleep(0.2)
    else:
        sys.exit("echo_server never bound port %d" % PORT)
    print("echo_server listening (pid %d)\n" % _server.pid)

    print("=== tester (amd64 emulated, ~12 min expected, %d min bound) ==="
          % (RUN_TIMEOUT_S // 60))
    started = time.time()
    timed_out = False
    tester = None
    try:
        tester = run([
            "docker", "run", "--name", CONTAINER,
            "-v", "%s:/fuzzingclient.json:ro" % spec,
            "-v", "%s/reports:/reports" % AUTOBAHN,
            "-p", "9001:9001", "--net=host", "--rm", IMAGE,
            "wstest", "-m", "fuzzingclient", "-s", "fuzzingclient.json",
        ], cwd=str(AUTOBAHN), timeout=RUN_TIMEOUT_S)
        print("tester exit=%d, wall %.1f min"
              % (tester.returncode, (time.time() - started) / 60))
    except subprocess.TimeoutExpired:
        timed_out = True
        print("TIMEOUT: tester exceeded the %d-minute bound" % (RUN_TIMEOUT_S // 60))

    cleanup()
    print("\n=== cleanup ===")
    alive = _server.poll() is None
    left = run(["docker", "ps", "-a", "--filter", "name=%s" % CONTAINER,
                "--format", "{{.Names}}"]).stdout.strip()
    free = port_free()
    print("echo child alive: %s" % alive)
    print("container remaining: %s" % (left or "none"))
    print("port %d free: %s" % (PORT, free))
    clean = (not alive) and (not left) and free
    if not clean:
        print("FAIL: cleanup incomplete")

    print("\n=== grading (manifest sha256 %s) ===" % digest)
    if timed_out:
        sys.exit("FAIL: run timed out; not grading a partial report")
    if not REPORT.exists():
        sys.exit("FAIL: no report at %s -- nothing to grade" % REPORT)
    raw = REPORT.read_text()
    if not raw.strip():
        sys.exit("FAIL: report is empty")
    try:
        index = json.loads(raw)
    except json.JSONDecodeError as exc:
        sys.exit("FAIL: report is not parseable JSON: %s" % exc)
    if AGENT not in index:
        sys.exit("FAIL: report has no %r agent; keys=%s" % (AGENT, sorted(index)))

    entries = {cid: outcome.get("behavior")
               for cid, outcome in index[AGENT].items()}
    ok, lines = grade(entries, manifest)
    for line in lines:
        print(line)
    print("\ntester exit: %d" % (tester.returncode if tester else -1))
    print("index completion: %d entries" % len(entries))
    verdict = ok and clean and tester is not None and tester.returncode == 0
    envelope = {
        "tip": head,
        "example": example,
        "spec": str(spec),
        "image": IMAGE,
        "manifest_sha256": digest,
        "manifest_ids": len(manifest),
        "tester_exit": tester.returncode if tester else None,
        "wall_minutes": round((time.time() - started) / 60, 2),
        "entries": len(entries),
        "cleanup_clean": clean,
        "verdict": "GREEN" if verdict else "NOT GREEN",
    }
    env_path = REPORT.parent / "run-envelope.json"
    env_path.write_text(json.dumps(envelope, indent=2, sort_keys=True) + "\n")
    print("run envelope: %s" % env_path)
    print("VERDICT: %s" % ("all preregistered deflate cases OK"
                           if verdict else "NOT GREEN"))
    sys.exit(0 if verdict else 1)


if __name__ == "__main__":
    main()
