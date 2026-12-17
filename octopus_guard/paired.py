"""Crash-recoverable binary + scoped package rollout for a systemd user service."""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from .bundles import _entry, _file, _sha, _tag, stage_bundle, verify_bundle, verify_inventory as inventory
from .config import atomic_write_bytes, atomic_write_json, default_state_dir, ensure_secure_dir, iso_utc, read_json, systemd_env
from .gates import check_status, run_verify
from .guard import GuardError, OctopusGuard
from .snapshot import create_snapshot, is_publication_path, normalize_scopes

TERMINAL = {"committed", "rolled_back"}
SAFE_PATH = re.compile(r"/[a-zA-Z0-9._/+:-]+")
UNIT = re.compile(r"[a-zA-Z0-9_.-]+\.service")
PAIR_ID = re.compile(r"pair-[0-9a-f]{20}")
ID = r"[a-zA-Z0-9_.-]+"
PACKAGE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
SCOPE = re.compile(rf"(?:registry/{ID}/{ID}|client/package-state/receipts/{ID}\.json)")
SHA = re.compile(r"[0-9a-f]{64}")
HELPER = "app/scripts/safe-self-update.cjs"
PKG_ROOT = "client/package-state/transactions"



def gate_failure_details(report):
    failed = report["failed_gates"]
    reasons = {}
    for name in failed:
        gate = report["gates"][name]
        reason = gate.get("reason")
        if not reason and gate.get("error_count"):
            reason = f"{gate['error_count']} invalid declarative JSON file(s)"
        if not reason:
            reason = f"exit_code={gate['returncode']}" if "returncode" in gate else "gate failed"
        reasons[name] = " ".join(str(reason).split())[:240]
    return {"failed_gates": failed, "gate_reasons": reasons}


class PairedGateError(GuardError):
    def __init__(self, message, report):
        self.details = gate_failure_details(report)
        summary = "; ".join(f"{name}: {reason}" for name, reason in self.details["gate_reasons"].items())
        super().__init__(f"{message}: {summary}" if summary else message)


def require_gates(report, message):
    if not report["ok"]:
        raise PairedGateError(message, report)

def require(test, message):
    if not test:
        raise GuardError(message)


def safe_path(value):
    require(isinstance(value, str) and SAFE_PATH.fullmatch(value), "unsafe absolute systemd path")
    p = Path(value)
    require(p.resolve() == p and str(p) == value, f"path must be canonical and non-symlink: {value}")
    return p


def verify_wrapper(wrapper, install, home, command):
    require(isinstance(wrapper, dict) and wrapper.keys() == {"path", "sha256", "via_sudo"}
            and isinstance(wrapper["sha256"], str) and SHA.fullmatch(wrapper["sha256"])
            and type(wrapper["via_sudo"]) is bool, "invalid exec_wrapper")
    path = safe_path(wrapper["path"])
    # Read and hash the same checked file descriptor. Nonblocking open also
    # makes a non-regular file fail promptly rather than waiting on a FIFO.
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        st = os.fstat(stream.fileno())
        require(stat.S_ISREG(st.st_mode), "exec_wrapper is not a regular file")
        data = stream.read()
    require(hashlib.sha256(data).hexdigest() == wrapper["sha256"], "exec_wrapper SHA-256 mismatch")
    script = data.decode("utf-8")
    # This is a literal-reference check, not an interpreter. The reviewed
    # digest pins the full wrapper including its shell control flow.
    script = re.sub(r"(?m)(?:^[ \t]*|[ \t]+)#[^\n]*", "", script)

    def references(literal):
        return re.search(r"(?:^|[\s\"';=(&|])" + re.escape(str(literal)) +
                         r"(?=$|[\s\"';)&|<>])", script) is not None

    home = Path(home)
    require(references(Path(install) / "octopus"), "exec_wrapper does not reference the target Octopus")
    require(references(home) or (home.name == ".octopus" and (
        references(f"HOME={home.parent}") or
        references(f'HOME="{home.parent}"') or references(f"HOME='{home.parent}'")
    )), "exec_wrapper does not reference the target Home")

    entry = re.fullmatch(r"\{\s*path=(\S+)\s*;\s*argv\[\]=([^;{}]+)\s*;[^{}]*\}\s*", command)
    argv = ["/usr/bin/sudo", "-n", str(path)] if wrapper["via_sudo"] else [str(path)]
    require(entry is not None and entry[1] == argv[0] and entry[2].split() == argv,
            "ExecStart does not match exec_wrapper")


def skipped_pairs(entries, packages, *, plan=False):
    require(isinstance(entries, list), "invalid skipped package list")
    pairs = []
    for item in entries:
        require(isinstance(item, dict) and (not plan or item.keys() == {"id", "action"}),
                "invalid skipped package record")
        pkg, action = item.get("id"), item.get("action")
        require(isinstance(pkg, str) and PACKAGE_ID.fullmatch(pkg)
                and isinstance(action, str) and re.fullmatch(r"[a-z][a-z0-9_]*", action),
                "invalid skipped package ID or action")
        require(action != "review_local_changes", "local package changes cannot be skipped")
        require(pkg not in packages, "skipped package intersects selected packages")
        pairs.append((pkg, action))
    require(len({pkg for pkg, _ in pairs}) == len(pairs), "duplicate skipped package ID")
    return sorted(pairs)


def verify_skipped(p, result):
    expected = skipped_pairs(p.get("expected_skipped", []), p["packages"], plan=True)
    actual = skipped_pairs(result.get("skipped"), p["packages"])
    require(actual == expected, "unexpected skipped packages or actions")


def node_env(p):
    node = p["node"]
    return {"OCTOPUS_NODE": node,
            "PATH": str(Path(node).parent) + os.pathsep + (os.environ.get("PATH") or os.defpath)}


def below(a, b):
    return a == b or b in a.parents


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def sync_tree(path):
    for folder, _, files in os.walk(path, topdown=False, followlinks=False):
        for name in files:
            p = Path(folder) / name
            if p.is_file() and not p.is_symlink():
                with p.open("rb") as stream:
                    os.fsync(stream.fileno())
        sync_dir(Path(folder))
    sync_dir(path.parent)


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def snapshot_identity(doc):
    return ({key: {k: v for k, v in entry.items() if k != "src_stat"}
             for key, entry in doc["entries"].items() if not is_publication_path(key)},
            {d for d in doc["dirs"] if not is_publication_path(d)})


class Paired:
    def __init__(self, state_dir, launcher=None):
        self.state = safe_path(str(Path(state_dir).expanduser().resolve()))
        self.pairs = ensure_secure_dir(self.state / "paired", 0o700)
        self.launcher = safe_path(str((launcher or Path(__file__).resolve().parents[1] / "bin/octopus-guard").resolve()))
        self.fd = None

    @contextlib.contextmanager
    def locked(self, nonblocking=False):
        fd = os.open(self.pairs / "rollout.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | (fcntl.LOCK_NB if nonblocking else 0))
            except BlockingIOError:
                raise GuardError("another paired operation holds the rollout lock") from None
            self.fd = fd
            yield
        finally:
            self.fd = None
            # Do not explicitly unlock: a command forked by a killed
            # coordinator holds its inherited copy until it exits.
            os.close(fd)

    def record_path(self, pair_id):
        require(isinstance(pair_id, str) and PAIR_ID.fullmatch(pair_id), "invalid pair id")
        return self.pairs / pair_id / "journal.json"

    def load(self, pair_id):
        j = read_json(self.record_path(pair_id))
        require(j.get("pair_id") == pair_id and j.get("schema_version") == 1, "invalid paired journal")
        return j

    def journal(self, j, phase, **extra):
        j.update(extra, phase=phase, updated_at=iso_utc())
        j.setdefault("history", []).append({"phase": phase, "ts": j["updated_at"]})
        atomic_write_json(self.record_path(j["pair_id"]), j)

    def cmd(self, argv, *, timeout=45, deadline=None, extra_env=None):
        if deadline is not None:
            remaining = deadline - time.time()
            require(remaining > 0, "paired forward deadline expired")
            timeout = min(timeout, remaining)
        # A process may spawn helpers; on a local timeout stop its whole process
        # group before allowing restoration. The mutation process inherits the lock.
        env = systemd_env()
        if extra_env:
            env.update(extra_env)
        timeout_bin = shutil.which("timeout")
        require(timeout_bin is not None, "GNU timeout is required to fence child processes")
        original = [str(a) for a in argv]
        bounded = [timeout_bin, "--kill-after=2s", f"{max(.01, timeout):.3f}s", *original]
        with subprocess.Popen(bounded, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, env=env, start_new_session=True,
                              pass_fds=(self.fd,) if self.fd is not None else ()) as proc:
            try:
                out, _ = proc.communicate(timeout=timeout + 3)
            except subprocess.TimeoutExpired:
                import signal
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(proc.pid, signal.SIGKILL)
                proc.communicate()
                raise GuardError(f"command timeout: {Path(str(argv[0])).name}") from None
            require(proc.returncode == 0, f"command failed: {Path(str(argv[0])).name} ({proc.returncode})")
            return out

    def ctl(self, *args, **kw):
        return self.cmd(["systemctl", "--user", *args], **kw)

    def unit_status(self, unit, **kw):
        out = self.ctl("show", unit, "-p", "ActiveState", "-p", "SubState", "-p", "MainPID",
                       "-p", "Result", **kw)
        return dict(line.split("=", 1) for line in out.splitlines() if "=" in line)

    def guard(self, p):
        return OctopusGuard(state_dir=self.state, octopus_bin=str(Path(p["install"]) / "octopus"))

    def paths(self, j):
        p = j["plan"]
        dest = Path(p["unit_dir"])
        name = f"octopus-guard-{j['pair_id']}"
        return (dest / f"{name}.service", dest / f"{name}.timer",
                dest / f"{p['unit']}.d/50-octopus-paired.conf",
                self.record_path(j["pair_id"]).parent / "stop-fence")

    def unit_write(self, p, text):
        p.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with p.open("x") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        sync_dir(p.parent)

    def arm(self, j):
        svc, timer, drop, marker = self.paths(j)
        stamp = datetime.fromtimestamp(j["deadline"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        python = safe_path(str(Path(sys.executable).resolve()))
        # Freeze the stdlib-only runner outside both mutable generations.
        frozen = self.record_path(j["pair_id"]).parent / "watchdog"
        package = frozen / "octopus_guard"
        package.mkdir(parents=True, mode=0o700)
        for source in Path(__file__).resolve().parent.glob("*.py"):
            shutil.copy2(source, package / source.name)
        (frozen / "bin").mkdir(mode=0o700)
        launcher = frozen / "bin/octopus-guard"
        shutil.copy2(self.launcher, launcher)
        sync_tree(frozen)
        self.unit_write(svc, (
            "[Unit]\nDescription=Paired Octopus rollback watchdog\n"
            "[Service]\nType=oneshot\nTimeoutStartSec=20min\n"
            f"ExecStart={python} -B {launcher} paired-rollback {j['pair_id']}"
            f" --state-dir {self.state} --watchdog --json\n"
        ))
        self.unit_write(timer, (
            "[Unit]\nDescription=Paired Octopus rollout deadline\n"
            f"[Timer]\nOnCalendar={stamp}\nOnCalendar=*-*-* *:*:00 UTC\n"
            "Persistent=true\nAccuracySec=1s\n"
            "[Install]\nWantedBy=timers.target\n"
        ))
        self.unit_write(drop, self.drop_text(marker))
        self.ctl("daemon-reload")
        runtime = ("--runtime",) if self.is_runtime_units(j["plan"]) else ()
        self.ctl("enable", *runtime, "--now", timer.name)
        status = self.unit_status(timer.name)
        require(status.get("ActiveState") == "active" and status.get("SubState") in {"waiting", "running"},
                "paired watchdog is not armed")

    @staticmethod
    def drop_text(marker):
        return f"[Unit]\nConditionPathExists=!{marker}\n"

    def disarm(self, j):
        svc, timer, drop, marker = self.paths(j)
        if timer.exists():
            runtime = ("--runtime",) if self.is_runtime_units(j["plan"]) else ()
            self.ctl("disable", *runtime, "--now", timer.name)
            timer.unlink()
        svc.unlink(missing_ok=True)
        if drop.exists() and drop.read_text() == self.drop_text(marker):
            drop.unlink()
            with contextlib.suppress(OSError):
                drop.parent.rmdir()
        marker.unlink(missing_ok=True)
        self.ctl("daemon-reload")

    def stop(self, j):
        _, _, drop, marker = self.paths(j)
        require(drop.is_file() and drop.read_text() == self.drop_text(marker), "missing expected stop fence")
        atomic_write_bytes(marker, b"do not start during paired restore\n")
        unit = j["plan"]["unit"]
        self.ctl("stop", unit)
        status = self.unit_status(unit)
        require(status.get("MainPID") == "0" and status.get("ActiveState") in {"inactive", "failed"},
                "target did not stop; no restoration attempted")

    def start(self, j, *, recovering=False):
        p = j["plan"]
        unit = p["unit"]
        if "exec_wrapper" in p:
            self.verify_exec_start(p)
        if recovering:
            # Clear both the failed state and systemd's start-rate counter.
            # Do this with the stop fence still in place.
            try:
                self.ctl("reset-failed", unit)
            except GuardError:
                status = self.unit_status(unit)
                if not (status.get("ActiveState") == "inactive" and status.get("Result") == "success"):
                    raise
        marker = self.paths(j)[3]
        marker.unlink(missing_ok=True)
        sync_dir(marker.parent)
        self.ctl("start", unit)
        status = self.unit_status(unit)
        require(status.get("ActiveState") == "active" and int(status.get("MainPID", "0")) > 0,
                "target service not active after start")

    def site_check(self, p, command, *, deadline=None):
        try:
            self.cmd(["/bin/sh", "-c", p[command]], timeout=60, deadline=deadline,
                     extra_env={**node_env(p), "OCTOPUS_HOME": p["home"],
                                "OCTOPUS_BIN": str(Path(p["install"]) / "octopus")})
        except GuardError as exc:
            raise GuardError(f"{command}: {exc}") from None

    def sync_declarations(self, p):
        home = Path(p["home"])
        for rel in p["scope"]:
            target = home / rel
            require(target.resolve() == target, f"declarative scope became a symlink: {rel}")
            if target.is_dir():
                sync_tree(target)
            else:
                if target.is_file():
                    with target.open("rb") as f:
                        os.fsync(f.fileno())
                while not target.parent.exists():
                    target = target.parent
                sync_dir(target.parent)

    def wait_ready(self, j, forward=False):
        p = j["plan"]
        deadline = time.time() + p.get("ready_timeout", 75)
        if forward:
            deadline = min(deadline, j["deadline"])
        while time.time() < deadline:
            status = check_status(Path(p["home"]), str(Path(p["install"]) / "octopus"),
                                  timeout=max(1, min(15, int(deadline - time.time()))), extra_env=node_env(p))
            if status["ok"]:
                return
            if self.unit_status(p["unit"]).get("ActiveState") in {"failed", "inactive"}:
                break
            time.sleep(.4)
        raise GuardError("target did not pass control readiness before deadline")

    def package_journal(self, p):
        home = Path(p["home"])
        journal = home / PKG_ROOT
        require(journal.resolve() == journal, "package journal path must not traverse symlinks")
        if not journal.exists():
            return []
        require(journal.is_dir(), "invalid package journal")
        return sorted(x.name for x in journal.iterdir() if x.name != ".octopus-publication")

    def no_transactions(self, p):
        require(not self.package_journal(p), "unfinished package transaction")

    def pins(self, p):
        home = Path(p["home"])
        for rel, sha in p.get("immutable", {}).items():
            require(_sha(_file(home, rel)) == sha, f"immutable file changed: {rel}")

    def package_script(self, j, action, *args, install=None, forward=False):
        p = j["plan"]
        base = str(install or p["install"])
        require(_sha(Path(j["helper"])) == self.manifest(j, "b")["files"][HELPER]["sha256"],
                "candidate swap helper changed")
        try:
            result = self.cmd([p["node"], j["helper"], *action, f"--install-dir={base}",
                               f"--home={p['home']}", *args, "--json"], timeout=150,
                              deadline=j["deadline"] if forward else None, extra_env=node_env(p))
            return json.loads(result)
        except (GuardError, ValueError) as exc:
            raise GuardError(f"{' '.join(action)}: {exc}") from None

    @staticmethod
    def is_runtime_units(p):
        return Path(p["unit_dir"]) == Path(systemd_env()["XDG_RUNTIME_DIR"]) / "systemd/user"

    def validate_plan(self, p):
        exact = {"home", "install", "unit", "unit_dir", "bundles", "a", "b", "scope", "packages",
                 "package_status_sha256", "preflight_cmd", "smoke_cmd"}
        optional = {"immutable", "node", "ttl", "exec_wrapper", "expected_skipped", "ready_timeout", "package_digest_mode"}
        require(isinstance(p, dict) and exact <= p.keys() <= exact | optional, "invalid paired plan fields")
        p = dict(p)
        for k in ("home", "install", "bundles", "unit_dir"):
            p[k] = str(safe_path(p[k]))
        home, install, bundles = map(Path, (p["home"], p["install"], p["bundles"]))
        require(all(x.is_dir() for x in (home, install, bundles)), "missing paired path")
        for a, b in ((home, install), (home, bundles), (install, bundles),
                     (home, self.state), (install, self.state), (install, self.launcher)):
            require(not below(a, b) and not below(b, a), "paired paths must be disjoint")
        require(isinstance(p["unit"], str) and UNIT.fullmatch(p["unit"]), "invalid user service unit")
        require(self.is_runtime_units(p) or Path(p["unit_dir"]) == Path.home() / ".config/systemd/user",
                "use the persistent or runtime systemd user unit directory")
        if self.is_runtime_units(p):
            require(p["unit"].startswith("octopus-guard-test-"), "runtime unit directory is for isolated tests only")
        else:
            require(self.state == default_state_dir().resolve(), "persistent pair must share the default guard lock/state")
        require(isinstance(p["a"], str) and isinstance(p["b"], str) and p["a"] != p["b"],
                "A and B must be different bundle tags")
        require(isinstance(p["scope"], list) and p["scope"], "scoped package owners and receipts are required")
        p["scope"] = list(normalize_scopes(p["scope"]))
        require(all(SCOPE.fullmatch(r) and not any(part.startswith(".") for part in Path(r).parts)
                    for r in p["scope"]), "scope must name exact registry owners or package receipts (never state/runs)")
        packages = p["packages"]
        require(isinstance(packages, list) and packages and len(set(packages)) == len(packages)
                and all(isinstance(i, str) and re.fullmatch(ID, i) for i in packages), "invalid package IDs")
        require(all(f"client/package-state/receipts/{i}.json" in p["scope"] for i in packages),
                "missing receipt scope for a selected package")
        require(isinstance(p["package_status_sha256"], str) and SHA.fullmatch(p["package_status_sha256"]),
                "pinned package status digest is required")
        p["package_digest_mode"] = p.get("package_digest_mode", "status")
        require(p["package_digest_mode"] in ("status", "review"),
                "package_digest_mode must be status or review")
        for cmd in ("preflight_cmd", "smoke_cmd"):
            require(isinstance(p[cmd], str) and p[cmd].strip(), "missing preflight/smoke command")
        p["ready_timeout"] = p.get("ready_timeout", 75)
        require(type(p["ready_timeout"]) is int and 30 <= p["ready_timeout"] <= 900,
                "ready_timeout must be 30..900 seconds")
        p["expected_skipped"] = [
            {"id": pkg, "action": action}
            for pkg, action in skipped_pairs(p.get("expected_skipped", []), packages, plan=True)
        ]
        p["ttl"] = p.get("ttl", 900)
        require(type(p["ttl"]) is int and 5 <= p["ttl"] <= 3600, "TTL must be 5..3600 seconds")
        p["node"] = str(safe_path(str(Path(p.get("node") or shutil.which("node") or "").resolve())))
        require(os.access(p["node"], os.X_OK) and Path(p["node"]).is_file()
                and not below(Path(p["node"]), install), "node executable must be outside the replaced generation")
        for rel, sha in p.get("immutable", {}).items():
            require(isinstance(sha, str) and SHA.fullmatch(sha), "invalid immutable SHA-256")
            require(not any(rel == scope or rel.startswith(scope + "/") for scope in p["scope"]),
                    "immutable pin overlaps rollout scope")
            _file(home, rel)
        return p

    def manifest(self, j, key):
        path = self.record_path(j["pair_id"]).parent / f"binary-{key}.json"
        require(_sha(path) == j[f"manifest_{key}"], "binary manifest changed")
        return read_json(path)

    def verify_scope_owners(self, j, install):
        p = j["plan"]
        root = Path(install)
        module = _file(root, "app/electron/localPackages.cjs")
        library = root / "app/build/cli/runtime/local-packages"
        code = """const fs=require('node:fs'), path=require('node:path');
const [modulePath,library,home,...ids]=process.argv.slice(1);
(async()=>{
 const api=require(modulePath), members=[];
 for(const id of ids){
   const source=await api.readLocalPackageSourcePackage({
     sourceRegistryRoot:path.join(library,'registry'), libraryRoot:library, packageId:id});
   const receipt=JSON.parse(fs.readFileSync(path.join(home,'client','package-state','receipts',id+'.json'),'utf8'));
   if(receipt.package_id!==id || !Array.isArray(receipt.members) || !Array.isArray(source.members)) throw Error('invalid ownership');
   for (const member of [...source.members,...receipt.members])
      members.push('registry/'+member.registry_kind+'/'+member.owner);
 }
 process.stdout.write(JSON.stringify(members));
})().catch(()=>{process.exitCode=1});"""
        result = self.cmd([p["node"], "-e", code, module, library, p["home"], *p["packages"]],
                          timeout=120, deadline=j["deadline"])
        required = json.loads(result)
        require(isinstance(required, list) and required and all(
                    isinstance(r, str) and SCOPE.fullmatch(r) and r in p["scope"] for r in required),
                "reviewed snapshot scopes do not cover all old and new package owners")

    def check_staged_distribution(self, j, staged):
        p = j["plan"]
        inventory(staged, self.manifest(j, "b"))
        runtime = "app/build/cli/runtime"
        for suffix in ("registry/interface", "local-packages/registry/interface",
                       "local-packages/packages", "local-packages/packs"):
            rel = f"{runtime}/{suffix}"
            require(_entry(staged, rel).is_dir(), f"staged distribution missing directory: {rel}")
        for rel in (f"{runtime}/registry/.octopus-source.json",
                    f"{runtime}/local-packages/registry/.octopus-source.json"):
            _file(staged, rel)
        for rel in ("octopus", f"{runtime}/bin/octopus"):
            require(os.access(_file(staged, rel), os.X_OK), f"staged executable is not runnable: {rel}")
        index = _file(staged, "app/cli/index.cjs")
        try:
            self.cmd([p["node"], index, "--version"], timeout=30, deadline=j["deadline"],
                     extra_env={**node_env(p), "OCTOPUS_HOME": p["home"],
                                "OCTOPUS_BIN": str(staged / "octopus")})
        except GuardError as exc:
            raise GuardError(f"staged CLI smoke failed: {exc}") from None

    def check_status_plan(self, j, install):
        p = j["plan"]
        self.verify_scope_owners(j, install)
        mode = p.get("package_digest_mode", "status")
        status = self.package_script(j, ("packages", mode), install=install, forward=True)
        if mode == "review":
            # Use the pinned candidate's package owner, not a guard-side digest
            # exemption. Never fall back to status if review is unsupported.
            candidates = status.get("packages")
            require(isinstance(candidates, list) and all(
                isinstance(row, dict)
                and isinstance(row.get("expected"), dict)
                and isinstance(row["expected"].get("reviewDigest"), str)
                and SHA.fullmatch(row["expected"]["reviewDigest"])
                and "installedDigest" not in row["expected"]
                and not row.get("error")
                and row.get("action") != "blocked"
                for row in candidates)
                and set(p["packages"]) <= {row["id"] for row in candidates},
                "invalid candidate package review contract")
        require(fingerprint(status) == p["package_status_sha256"], "candidate package status/review differs from reviewed digest")
        require(isinstance(status.get("baseline"), list) and all(
                    row.get("state") == "current" for row in status["baseline"]),
                "candidate package baseline reports drift")
        opts = ("--with-chat-client", "--only=" + ",".join(p["packages"]))
        dry = self.package_script(j, ("packages", "sync"), *opts, "--dry-run", install=install, forward=True)
        verify_skipped(p, dry)
        require(dry.get("applied") is False and isinstance(dry.get("repair"), list) and sorted(dry["repair"]) == sorted(p["packages"]),
                "unexpected package sync plan")
        return opts

    def tx(self, j):
        g = self.guard(j["plan"])
        key = j.get("tx_id")
        if key:
            for d in (g.completed_dir, g.active_dir):
                path = d / f"{key}.json"
                if path.is_file():
                    tx = read_json(path)
                    require(tx.get("paired_owner") == j["pair_id"], "paired transaction owner mismatch")
                    return tx
            raise GuardError("paired declarative transaction disappeared")
        match = [tx for tx in g._load_active_txs() if tx.get("paired_owner") == j["pair_id"]]
        require(len(match) <= 1, "ambiguous paired declarative ownership")
        return match[0] if match else None

    def verify_a_declarations(self, j, tx):
        p = j["plan"]
        expected = read_json(Path(tx["snapshot_dir"]) / "manifest.json")
        require(expected.get("paired_owner") == j["pair_id"] and expected.get("scopes") == p["scope"],
                "declarative snapshot scope/owner changed")
        require(_sha(Path(tx["snapshot_dir"]) / "manifest.json") == j.get("declarative_manifest"),
                "declarative manifest changed")
        import tempfile
        with tempfile.TemporaryDirectory(dir=self.record_path(j["pair_id"]).parent, prefix="verify-") as tmp:
            observed = create_snapshot(Path(p["home"]), Path(tmp), scopes=p["scope"])
        require(snapshot_identity(expected) == snapshot_identity(observed), "restored declarations differ from A")

    def pending_recovery(self, j):
        p = j["plan"]
        if not self.package_journal(p):
            return
        # Use the exact Candidate B package owner, not the older A implementation.
        candidate = _file(Path(j["bundle_b"]) / "files", "app/electron/localPackages.cjs")
        manifest = self.manifest(j, "b")
        require(_sha(candidate) == manifest["files"]["app/electron/localPackages.cjs"]["sha256"],
                "candidate package recovery owner changed")
        source = Path(j["bundle_b"]) / "files/app/build/cli/runtime"
        publisher = _file(Path(j["bundle_b"]) / "files", "app/electron/packageStorage.cjs")
        require(_sha(publisher) == manifest["files"]["app/electron/packageStorage.cjs"]["sha256"],
                "candidate package publisher changed")
        # The same root and publication contract as the package owner.
        code = """const [modulePath,publisher,source,home]=process.argv.slice(1);
const path=require('node:path');
const registry=path.join(source,'local-packages','registry');
require(modulePath).recoverLocalPackageTransactions({
  sourceRegistryRoot:registry,
  activeRegistryRoot:path.join(home,'registry'),
  stateRoot:path.join(home,'client','package-state'),
  libraryRoot:path.join(source,'local-packages'),
  publication:require(publisher).createPackageStoragePublisher(registry,source,home)
}).then(()=>{},()=>{process.exitCode=1});"""
        self.cmd([p["node"], "-e", code, candidate, publisher, source, p["home"]], timeout=120, extra_env=node_env(p))
        self.no_transactions(p)

    def rollback_locked(self, j, reason):
        pair = j["pair_id"]
        if j["phase"] in TERMINAL:
            self.disarm(j)
            return j
        tx = self.tx(j)
        if tx and tx.get("status") == "committed":
            self.journal(j, "committed", commit_recovered=True, service_healthy=True)
            self.disarm(j)
            return j
        previous = j.get("rollback_from", j["phase"])
        self.journal(j, "rolling_back", rollback_from=previous, rollback_reason=reason,
                     rollback_applied=False, service_healthy=False,
                     recovery_attempts=j.get("recovery_attempts", 0) + 1)
        p = j["plan"]
        live = Path(p["install"])
        work = Path(j["work"])
        try:
            if previous == "prepared" or (previous == "reserving" and tx is None):
                # No stop or forward mutation was authorized yet.
                self.journal(j, "rolled_back", rollback_applied=False, rollback_needed=False, service_healthy=None)
            else:
                self.stop(j)
                self.journal(j, "rollback_stopped")
                self.pending_recovery(j)
                a = self.manifest(j, "a")
                try:
                    inventory(live, a)
                except (ValueError, OSError, GuardError):
                    prev = live.with_name(live.name + ".prev")
                    failed = live.with_name(live.name + ".failed")
                    use_helper = False
                    if prev.exists() and not failed.exists() and not failed.is_symlink():
                        try:
                            inventory(prev, a)
                            use_helper = live.is_dir() and not live.is_symlink()
                        except (GuardError, OSError, ValueError):
                            pass
                    if use_helper:
                        try:
                            require(self.package_script(j, ("rollback",)).get("applied") is True,
                                    "safe-self-update refused rollback")
                            inventory(live, a)
                        except (OSError, ValueError, GuardError):
                            use_helper = False
                    if not use_helper:
                        staged = work / "A" / "files"
                        inventory(staged, a)
                        if live.exists() or live.is_symlink():
                            quarantine = work / ("failed-" + secrets.token_hex(6))
                            live.rename(quarantine)
                        staged.rename(live)
                inventory(live, a)
                sync_dir(live.parent)
                staging = live.with_name(live.name + ".staging")
                if previous in {"swapping", "swapped", "syncing", "synced", "started", "verified"} and staging.exists():
                    inventory(staging, self.manifest(j, "b"))
                    staging.rename(work / ("stopped-staging-" + secrets.token_hex(6)))
                    sync_dir(live.parent)
                self.journal(j, "rollback_binary_restored")
                if tx:
                    if "declarative_manifest" not in j:
                        require(previous in {"reserving", "reserving_stopped"}, "paired snapshot digest missing after forward mutation")
                        # Crash between fenced begin and recording its result:
                        # no forward mutation has yet been enabled.
                        self.journal(j, "rollback_binary_restored", tx_id=tx["tx_id"],
                                     declarative_manifest=_sha(Path(tx["snapshot_dir"]) / "manifest.json"))
                    if tx.get("status") == "active":
                        result = self.guard(p).rollback(tx["tx_id"], paired_owner=pair,
                                                       reason="paired_" + reason, no_restart=True, no_alert=True)
                        require(result.get("rollback_applied") is True, "paired declarative restore failed")
                    else:
                        require(tx.get("status") == "rolled_back", "unexpected declarative recovery status")
                    self.verify_a_declarations(j, tx)
                self.pins(p)
                self.no_transactions(p)
                self.sync_declarations(p)
                self.journal(j, "rollback_restored", rollback_applied=True)
                self.start(j, recovering=True)
                self.wait_ready(j)
                gates = run_verify(home=Path(p["home"]), octopus_bin=str(live / "octopus"), extra_env=node_env(p))
                self.journal(j, "rolled_back", rollback_applied=True, service_healthy=gates["ok"],
                             recovery_failed_gates=gates["failed_gates"],
                             recovery_gate_reasons=gate_failure_details(gates)["gate_reasons"])
            self.disarm(j)
            return j
        except Exception as exc:
            self.journal(j, "rollback_failed", rollback_error=str(exc))
            raise

    def rollback(self, pair_id, watchdog=False):
        if watchdog:
            initial = self.load(pair_id)
            # The recurring calendar also retries a killed/rebooted recovery,
            # but calendar edges before the exact deadline cannot race forward.
            if initial["phase"] not in TERMINAL and time.time() < initial["deadline"]:
                return {**initial, "watchdog_waiting": True}
            if initial["phase"] == "rollback_failed" and initial.get("recovery_attempts", 0) >= 3:
                return {**initial, "watchdog_exhausted": True}
        with self.locked():
            j = self.load(pair_id)
            return self.rollback_locked(j, "watchdog" if watchdog else "manual")

    def gc(self, pair_id, *, apply=False):
        """Archive owned swap artifacts; never delete or edit a generation."""
        with self.locked(nonblocking=True):
            j = self.load(pair_id)
            p = j["plan"]
            live = safe_path(p["install"])
            g = self.guard(p)
            with g._locked():
                require(not any(g.active_dir.glob("*.json")), "active guard transaction")
                require(j["phase"] in TERMINAL and j.get("service_healthy") is True,
                        "pair is not terminal and healthy")
                for f in self.pairs.glob("pair-*/journal.json"):
                    other = read_json(f)
                    require(other["phase"] in TERMINAL, "another pair is unfinished")
                    if other["pair_id"] != pair_id and other["plan"]["install"] == p["install"]:
                        require(other["history"][0]["ts"] < j["history"][0]["ts"],
                                "GC requires the newest pair for this install")
                self.no_transactions(p)
                self.verify_exec_start(p)
                unit = self.unit_status(p["unit"])
                require(unit.get("ActiveState") == "active" and int(unit.get("MainPID", 0)) > 0,
                        "target unit is not active")
                require_gates(run_verify(home=Path(p["home"]), octopus_bin=str(live / "octopus"),
                                         extra_env=node_env(p)), "target health gates failed")
                inventory(live, self.manifest(j, "b" if j["phase"] == "committed" else "a"))
                require(self.unit_status(p["unit"]).get("MainPID") == unit["MainPID"],
                        "target changed during GC verification")
                work = live.parent / (".octopus-" + pair_id)
                require(Path(j["work"]) == work, "unexpected paired work path")
                archive = live.parent / (".octopus-gc-" + pair_id)
                candidates = []
                staging = live.with_name(live.name + ".staging")
                require(not staging.exists() and not staging.is_symlink(),
                        "unowned staging sibling; investigate before GC")
                for suffix, side in ((".prev", "a"), (".failed", "b")):
                    entry = live.with_name(live.name + suffix)
                    if entry.exists() or entry.is_symlink():
                        seen = {row["phase"] for row in j["history"]}
                        require(("swapped" in seen or "swapping" in seen)
                                and (suffix != ".failed" or j.get("rollback_applied") is True),
                                "swap sibling has no matching journal phase")
                        inventory(entry, self.manifest(j, side))
                        candidates.append(entry)
                if work.exists() or work.is_symlink():
                    require(work.is_dir() and not work.is_symlink() and work.stat().st_uid == os.getuid()
                            and stat.S_IMODE(work.stat().st_mode) == 0o700, "unsafe paired work directory")
                    candidates.append(work)
                result = {"ok": True, "pair_id": pair_id, "archive": str(archive),
                          "paths": [str(x) for x in candidates], "applied": False}
                if not apply or not candidates:
                    return result
                require(not archive.is_symlink(), "unsafe paired archive")
                if archive.exists():
                    require(j.get("gc_archive") == str(archive) and archive.is_dir()
                            and archive.stat().st_uid == os.getuid()
                            and stat.S_IMODE(archive.stat().st_mode) == 0o700, "unowned paired archive")
                else:
                    self.journal(j, j["phase"], gc_archive=str(archive))
                    archive.mkdir(mode=0o700)
                    sync_dir(archive.parent)
                for entry in candidates:
                    dest = archive / entry.name
                    require(not dest.exists() and not dest.is_symlink(), "paired archive destination occupied")
                for entry in candidates:
                    entry.rename(archive / entry.name)
                    sync_dir(archive)
                    sync_dir(entry.parent)
                self.journal(j, j["phase"], gc_completed_at=iso_utc())
                return {**result, "applied": True}

    def verify_exec_start(self, p):
        command = self.ctl("show", p["unit"], "-p", "ExecStart", "--value")
        if "exec_wrapper" in p:
            verify_wrapper(p["exec_wrapper"], p["install"], p["home"], command)
        else:
            require(f"path={Path(p['install'])}/octopus " in command and p["home"] in command,
                    "user unit ExecStart must point to the exact install octopus and explicit Home")

    def rollout(self, raw):
        p = self.validate_plan(raw)
        with self.locked(nonblocking=True):
            for path in self.pairs.glob("pair-*/journal.json"):
                old = read_json(path)
                require(old.get("phase") in TERMINAL, "an unfinished paired rollout needs recovery")
            guard = self.guard(p)
            require(not any(guard.active_dir.glob("*.json")), "another guard transaction is active")
            self.no_transactions(p)
            self.pins(p)
            live = Path(p["install"])
            require(not any(live.with_name(live.name + x).exists() or live.with_name(live.name + x).is_symlink()
                            for x in (".prev", ".staging", ".failed")),
                    "existing swap siblings must be handled outside this rollout")
            self.verify_exec_start(p)
            initial = self.unit_status(p["unit"])
            require(initial.get("ActiveState") == "active" and int(initial.get("MainPID", "0")) > 0,
                    "target service must be active before rollout")
            home = Path(p["home"])
            require_gates(run_verify(home=home, octopus_bin=str(live / "octopus"), extra_env=node_env(p)),
                          "A preflight gates failed")
            self.site_check(p, "preflight_cmd")
            pair = "pair-" + secrets.token_hex(10)
            work = live.parent / (".octopus-" + pair)
            work.mkdir(mode=0o700)
            path = self.record_path(pair)
            path.parent.mkdir(mode=0o700)
            bundles = Path(p["bundles"])
            j = {"schema_version": 1, "pair_id": pair, "plan": p, "work": str(work)}
            for side in ("a", "b"):
                tag = p[side]
                verify_bundle(bundles, tag)
                source = _tag(bundles, tag)
                j[f"bundle_{side}"] = str(source)
                source_manifest = source / "manifest.json"
                j[f"manifest_{side}"] = _sha(source_manifest)
                atomic_write_bytes(path.parent / f"binary-{side}.json", source_manifest.read_bytes())
                stage_bundle(bundles, tag, work / side.upper())
            inventory(live, self.manifest(j, "a"))
            j["helper"] = str(_file(Path(j["bundle_b"]) / "files", HELPER))
            require(_sha(Path(j["helper"])) == self.manifest(j, "b")["files"][HELPER]["sha256"],
                    "safe-self-update helper differs from candidate")
            sync_tree(work)
            j["deadline"] = int(time.time()) + p["ttl"]
            self.journal(j, "prepared")
            try:
                self.check_staged_distribution(j, work / "B/files")
                self.check_status_plan(j, work / "B/files")
                self.arm(j)
                self.site_check(p, "preflight_cmd", deadline=j["deadline"])
                if "exec_wrapper" in p:
                    self.verify_exec_start(p)
                self.no_transactions(p)
                self.pins(p)
                with guard._locked():
                    require(not any(guard.active_dir.glob("*.json")), "another guard transaction is active")
                    self.journal(j, "stopping")
                self.stop(j)
                self.journal(j, "stopped")
                self.check_status_plan(j, work / "B/files")
                self.journal(j, "reserving_stopped")
                tx = guard.begin(home=home, ttl=p["ttl"] + 180, scopes=p["scope"], no_timer=True,
                                 no_restart=True, no_alert=True, reason="paired rollout " + pair, paired_owner=pair)
                snapshot = Path(tx["snapshot_dir"])
                sync_tree(snapshot)
                self.journal(j, "snapshotted", tx_id=tx["tx_id"],
                             declarative_manifest=_sha(snapshot / "manifest.json"))
                tx = self.tx(j)
                self.verify_a_declarations(j, tx)
                self.no_transactions(p)
                inventory(live, self.manifest(j, "a"))
                # Swap helper's standalone layout owns these three fixed sibling names.
                self.journal(j, "swapping")
                (work / "B/files").rename(live.with_name(live.name + ".staging"))
                sync_dir(live.parent)
                require(self.package_script(j, ("swap",), "--dry-run", forward=True).get("applied") is False,
                        "invalid swap preview")
                require(self.package_script(j, ("swap",), forward=True).get("applied") is True, "binary swap refused")
                sync_dir(live.parent)
                inventory(live, self.manifest(j, "b"))
                self.journal(j, "swapped")
                opts = self.check_status_plan(j, live)
                self.no_transactions(p)
                self.journal(j, "syncing")
                result = self.package_script(j, ("packages", "sync"), *opts, forward=True)
                rows = result.get("results", [])
                verify_skipped(p, result)
                require(result.get("applied") is True and sorted(r["id"] for r in rows) == sorted(p["packages"])
                        and all(r.get("repaired") is True for r in rows), "package sync failed or scope differed")
                self.no_transactions(p)
                self.pins(p)
                self.sync_declarations(p)
                self.journal(j, "synced")
                self.start(j)
                self.journal(j, "started")
                self.wait_ready(j, forward=True)
                verify = run_verify(home=home, octopus_bin=str(live / "octopus"), extra_env=node_env(p))
                require_gates(verify, "candidate verification failed")
                self.site_check(p, "smoke_cmd", deadline=j["deadline"])
                self.pins(p)
                self.no_transactions(p)
                self.journal(j, "verified")
                def verify_commit(**options):
                    gates = run_verify(**options, extra_env=node_env(p))
                    if gates["ok"]:
                        self.site_check(p, "smoke_cmd", deadline=j["deadline"])
                    self.pins(p)
                    self.no_transactions(p)
                    inventory(live, self.manifest(j, "b"))
                    return gates
                guard._verify = verify_commit
                result = guard.commit(tx["tx_id"], paired_owner=pair, paired_deadline=j["deadline"])
                if not result["ok"] and not result.get("verify", {}).get("ok", True):
                    require_gates(result["verify"], "paired declarative commit refused")
                require(result["ok"], "paired declarative commit refused")
                self.journal(j, "committed", service_healthy=True)
                self.disarm(j)
                return j
            except Exception as exc:
                self.journal(j, j["phase"], forward_error=str(exc),
                             **({"forward_gate_failure": exc.details} if isinstance(exc, PairedGateError) else {}))
                result = self.rollback_locked(j, "forward_failure")
                result["ok"] = result["phase"] == "committed"
                return result
