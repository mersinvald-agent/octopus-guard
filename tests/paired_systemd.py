"""Opt-in rehearsals on a real user manager; never uses the live install/Home.

Run: python3 -B tests/paired_systemd.py --swap-helper /offline/.../safe-self-update.cjs
The actual helper runs swap/rollback. Minimal package-owner and CLI doubles
expose the same installer/gate protocol and provide observable generations.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import uuid

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
from octopus_guard.paired import fingerprint

GUARD = REPO / "bin/octopus-guard"
PACKAGE = "fixture_fixture"
OWNER = "fixture"


def put(path, value, mode=0o600):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value)
    path.chmod(mode)


OCTOPUS = r'''#!/usr/bin/python3
import json,os,pathlib,shutil,signal,subprocess,sys,time
root=pathlib.Path(__file__).resolve().parent
home=pathlib.Path(sys.argv[sys.argv.index("--home")+1])
gen=(root/"generation").read_text()
if sys.argv[1]!="up":
    node=(home/"expected-node").read_text()
    if os.environ.get("OCTOPUS_NODE")!=node or shutil.which("node")!=node:
        sys.exit(91)
decl=home/"registry/interface/fixture/interface.json"
runtime=root/"app/build/cli/runtime"
crash=gen=="B" and (home/"crash-loop").exists()
if sys.argv[1]=="up":
    if not (runtime/"registry/interface").is_dir(): sys.exit(92)
    def log(event):
        with (home.parent/"lifecycle").open("a") as f:
            f.write(event+" "+gen+" "+json.loads(decl.read_text())["generation"]+"\n")
    def stop(*args): log("stop"); sys.exit(0)
    signal.signal(signal.SIGTERM,stop)
    log("start")
    if crash:
        time.sleep(.8)
        sys.exit(1)
    while True: time.sleep(.1)
elif sys.argv[1]=="status":
    if crash:
        unit=(home/"unit").read_text()
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            result=subprocess.check_output(["systemctl","--user","show",unit,"-p","Result","--value"],text=True).strip()
            logs=subprocess.check_output(["journalctl","--user","-u",unit,"-n","30","--no-pager","--output","cat"],text=True)
            if result=="start-limit-hit" or "Start request repeated too quickly" in logs:
                (home.parent/"saw-start-limit").write_text("start-limit-hit")
                break
            time.sleep(.05)
    print(json.dumps(dict(ready=not crash,runtimeReady=not crash,clientReady=not crash,interfaceFailures=[])))
elif sys.argv[1]=="packages":
    ok=json.loads(decl.read_text())["generation"]==gen
    print(json.dumps(dict(ok=ok,issues=[],packageDrift=[])))
    sys.exit(0 if ok else 1)
else:
    print('{"ok":true}')
'''


OWNER_CODE = r'''
const fs=require("node:fs"), path=require("node:path"), cp=require("node:child_process");
const members=[{registry_kind:"interface",owner:"fixture"}];
const id="fixture_fixture";
module.exports.readLocalPackageSourcePackage=async()=>({members});
module.exports.inspectLocalPackageCatalog=async({activeRegistryRoot})=>{
 const changed=JSON.parse(fs.readFileSync(path.join(activeRegistryRoot,"interface/fixture/interface.json"))).generation==="A";
 const packages=[{id,available:true,materialized:true,installed:true,receipt_state:"valid",
  update_available:changed,source_digest:"B",installed_digest:changed?"A":"B",receipt_digest:"A"}];
 if(fs.existsSync(path.join(path.dirname(activeRegistryRoot),"expect-skip"))){
  packages.push({id:"deferred_fixture",available:true,materialized:true,installed:true,
   receipt_state:"valid",update_available:true,source_digest:"B",installed_digest:"A",receipt_digest:"A"});
 }
 return {errors:[],packages};
};
module.exports.repairLocalPackages=async({activeRegistryRoot,stateRoot})=>{
 const home=path.dirname(activeRegistryRoot);
 const unit=fs.readFileSync(path.join(home,"unit"),"utf8");
 const ctl=(...args)=>cp.spawnSync("systemctl",["--user",...args],{stdio:"ignore"});
 if(ctl("is-active","--quiet",unit).status===0)throw Error("package sync did not stop the unit");
 ctl("start",unit); // simulate a competing manual restart; the stop fence must reject it
 if(ctl("is-active","--quiet",unit).status===0)throw Error("stop fence failed");
 fs.writeFileSync(path.join(activeRegistryRoot,"interface/fixture/interface.json"),'{"generation":"B"}');
 const publication=path.join(activeRegistryRoot,"interface/fixture/.octopus-publication");
 fs.mkdirSync(publication,{recursive:true});
 fs.writeFileSync(path.join(publication,"active.lock"),"preserve");
 fs.writeFileSync(path.join(publication,"note.json"),"{}");
 fs.writeFileSync(path.join(stateRoot,"receipts",id+".json"),JSON.stringify({package_id:id,members,generation:"B"}));
 return {changed:true};
};
'''


def wait_for(fn, seconds=25):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        value = fn()
        if value:
            return value
        time.sleep(.12)
    raise AssertionError("timeout waiting for fixture condition")


def invoke(argv, *, check=True, **kwargs):
    return subprocess.run([str(x) for x in argv], text=True, capture_output=True, check=check,
                          timeout=55, **kwargs)


def ctl(*argv, check=True):
    return invoke(["systemctl", "--user", *argv], check=check).stdout.strip()


def scenario(kind, helper, runtime):
    with tempfile.TemporaryDirectory(prefix="octopus-paired-test-") as folder:
        root = Path(folder).resolve()
        node = Path(shutil.which("node")).resolve()
        install, source_b, home, bundles, state = (root / x for x in ("install", "B", "home", "bundles", "guard"))
        unit = f"octopus-guard-test-{uuid.uuid4().hex[:12]}.service"
        unit_path = runtime / unit
        declaration = home / "registry/interface/fixture/interface.json"
        put(declaration, '{"generation":"A"}')
        receipt = home / "client/package-state/receipts" / f"{PACKAGE}.json"
        put(receipt, json.dumps({"package_id": PACKAGE, "members": [
            {"registry_kind": "interface", "owner": OWNER}], "generation": "A"}))
        sentinels = {home / "ledger/movements.jsonl": '{"must_survive":true}\n',
                     home / "state/runs/live.json": '{"run_generation":47}\n'}
        for p, payload in sentinels.items():
            put(p, payload)
        put(home / "unit", unit)
        put(home / "expected-node", str(node))
        if kind == "crash-loop":
            put(home / "crash-loop", "")
        if kind == "smoke-fail":
            put(home / "expect-skip", "")
        for gen, target in (("A", install), ("B", source_b)):
            put(target / "octopus", OCTOPUS, 0o755)
            put(target / "generation", gen)
            runtime_tree = target / "app/build/cli/runtime"
            put(runtime_tree / "runtime-build-receipt.json",
                json.dumps({"schema": "octopus.cli_runtime_distribution", "revision": gen}))
            put(runtime_tree / "registry/mark/pin/mark.json", "{}")
            put(runtime_tree / "registry/.octopus-source.json", "{}")
            put(runtime_tree / "local-packages/registry/.octopus-source.json", "{}")
            put(runtime_tree / "bin/octopus", "#!/bin/sh\nexit 0\n", 0o755)
            for rel in ("registry/interface", "local-packages/registry/interface",
                        "local-packages/packages", "local-packages/packs"):
                if not (gen == "B" and kind == "incomplete" and rel == "registry/interface"):
                    (runtime_tree / rel).mkdir(parents=True)
            put(target / "app/cli/index.cjs",
                "const fs=require('node:fs'), path=require('node:path');\n"
                "const r=path.resolve(__dirname,'../build/cli/runtime');\n"
                "if(process.argv[2]!=='--version'||!fs.statSync(path.join(r,'registry/interface')).isDirectory()) process.exit(2);\n"
                "console.log('fixture Octopus 0.1.2');\n")
            put(target / "app/scripts/safe-self-update.cjs", helper.read_text())
            put(target / "app/electron/localPackages.cjs", OWNER_CODE)
            put(target / "app/electron/packageStorage.cjs", "exports.createPackageStoragePublisher=()=>({});\n")
        import hashlib
        pin = home / "registry/mark/pin/mark.json"
        put(pin, "{}")
        for tag, source in (("A", install), ("B", source_b)):
            invoke([GUARD, "binary-snapshot", tag, "--root", source, "--bundles-dir", bundles,
                    "--octopus-bin", source / "octopus",
                    "--include", "octopus", "--include", "generation", "--include", "app"])
        install.rename(root / "A-source")
        staged_a = root / "staged-A"
        invoke([GUARD, "binary-stage", "A", "--bundles-dir", bundles, "--destination", staged_a,
                "--octopus-bin", root / "A-source/octopus"])
        (staged_a / "files").rename(install)
        assert not list((install / "app/build/cli/runtime/registry/interface").iterdir())
        preview = invoke([node, source_b / "app/scripts/safe-self-update.cjs", "packages", "status",
                          f"--install-dir={source_b}", f"--home={home}", "--json"])
        smoke = {"happy": "true", "smoke-fail": "false", "sigkill": "sleep 14", "crash-loop": "true", "incomplete": "true"}[kind]
        plan = {"home": str(home), "install": str(install), "unit": unit, "unit_dir": str(runtime),
                "bundles": str(bundles), "a": "A", "b": "B", "node": str(node),
                "scope": ["registry/interface/fixture", f"client/package-state/receipts/{PACKAGE}.json"],
                "packages": [PACKAGE], "package_status_sha256": fingerprint(json.loads(preview.stdout)),
                "preflight_cmd": "true", "smoke_cmd": smoke, "ttl": 13,
                "immutable": {"registry/mark/pin/mark.json": hashlib.sha256(b"{}").hexdigest()}}
        command = f"{install}/octopus up --home {home}"
        if kind == "smoke-fail":
            wrapper = root / "wrapper"
            put(wrapper, f"#!/bin/sh\nexec {command}\n", 0o755)
            plan.update(exec_wrapper={"path": str(wrapper), "sha256": hashlib.sha256(wrapper.read_bytes()).hexdigest(),
                                      "via_sudo": False},
                        expected_skipped=[{"id": "deferred_fixture", "action": "repair"}], ready_timeout=120)
            command = str(wrapper)
        put(root / "plan.json", json.dumps(plan))
        limits = "[Unit]\nStartLimitIntervalSec=35\nStartLimitBurst=3\n" if kind == "crash-loop" else ""
        restart = "Restart=on-failure\nRestartSec=30ms\n" if kind == "crash-loop" else ""
        put(unit_path, f"{limits}[Service]\nExecStart={command}\nTimeoutStopSec=5s\n{restart}")
        process = None
        def get_journal():
            all_journals = list((state / "paired").glob("pair-*/journal.json"))
            return json.loads(all_journals[0].read_text()) if all_journals else {}
        try:
            ctl("daemon-reload")
            ctl("start", unit)
            wait_for(lambda: (root / "lifecycle").exists())
            pid_a = ctl("show", unit, "-p", "MainPID", "--value")
            flow = [str(GUARD), "paired-rollout", "--plan", str(root / "plan.json"), "--state-dir", str(state), "--json"]
            if kind == "sigkill":
                process = subprocess.Popen(flow, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                wait_for(lambda: get_journal().get("phase") == "started" or process.poll() is not None)
                pre = get_journal()
                assert pre.get("phase") == "started", (pre, process.communicate(timeout=1))
                tx = pre["tx_id"]
                guard = lambda *a: invoke([GUARD, *a, "--state-dir", state, "--json"], check=False)
                assert guard("rollback", tx, "--force", "--no-alert").returncode == 1
                assert guard("commit", tx).returncode == 1
                assert (install / "generation").read_text() == "B"
                assert json.loads(declaration.read_text())["generation"] == "B"
                os.kill(process.pid, signal.SIGKILL)
                assert process.wait(timeout=2) == -signal.SIGKILL
                # No recovery CLI is called. Let the real watchdog trigger.
                wait_for(lambda: get_journal().get("phase") in ("rolled_back", "rollback_failed"), 32)
                result = get_journal()
                assert result.get("rollback_reason") == "watchdog", result
            else:
                run = invoke(flow, check=False)
                result = json.loads(run.stdout)
                assert run.returncode == (0 if kind == "happy" else 1), (result, run.stderr)
            if kind == "happy":
                assert result["phase"] == "committed", result
                time.sleep(max(0, result["deadline"] - time.time()) + 1.5)
                assert get_journal()["phase"] == "committed"
                explicit = invoke([GUARD, "paired-rollback", result["pair_id"], "--state-dir", state])
                assert json.loads(explicit.stdout)["phase"] == "committed"
            elif kind == "incomplete":
                assert result["phase"] == "rolled_back" and not result["rollback_needed"], result
                assert "staged distribution missing directory" in result["forward_error"], result
                assert pid_a == ctl("show", unit, "-p", "MainPID", "--value")
            else:
                assert result["phase"] == "rolled_back" and result["rollback_applied"] and result["service_healthy"], result
            want = "B" if kind == "happy" else "A"
            assert (install / "generation").read_text() == want
            assert json.loads(declaration.read_text())["generation"] == want
            assert json.loads(receipt.read_text())["generation"] == want
            assert ctl("is-active", unit) == "active"
            life = (root / "lifecycle").read_text().splitlines()
            if kind == "incomplete":
                assert life == ["start A A"], life
            elif kind == "crash-loop":
                marker = root / "saw-start-limit"
                assert marker.exists() and marker.read_text() == "start-limit-hit", (
                    life, result, ctl("show", unit, "-p", "StartLimitBurst", "-p", "Restart"),
                    invoke(["journalctl", "--user", "-u", unit, "-n", "30", "--no-pager"], check=False).stdout)
                assert life[:2] == ["start A A", "stop A A"] and life[-1] == "start A A", life
                assert life[2:-1].count("start B B") >= 2 and set(life[2:-1]) == {"start B B"}, life
            else:
                expected = ["start A A", "stop A A", "start B B"]
                if kind != "happy":
                    expected += ["stop B B", "start A A"]
                assert life == expected, life
            if kind not in ("happy", "incomplete"):
                pub = declaration.parent / ".octopus-publication"
                assert (pub / "active.lock").read_text() == "preserve"
                assert (pub / "note.json").exists()
            assert all(p.read_text() == payload for p, payload in sentinels.items())
            assert not list((state / "active").glob("*.json"))
            if kind == "happy":
                gc = [GUARD, "paired-gc", result["pair_id"], "--state-dir", state]
                prev = install.with_suffix(".prev")
                work = Path(result["work"])
                preview = json.loads(invoke(gc).stdout)
                assert not preview["applied"] and prev.exists() and work.exists()
                active = state / "active" / "fixture.json"
                put(active, "{}")
                assert invoke([*gc, "--apply"], check=False).returncode == 1
                active.unlink()
                (prev / "unexpected").write_text("unknown")
                assert invoke([*gc, "--apply"], check=False).returncode == 1
                (prev / "unexpected").unlink()
                archive = json.loads(invoke([*gc, "--apply"]).stdout)
                assert archive["applied"] and not prev.exists() and not work.exists()
                assert (Path(archive["archive"]) / prev.name / "generation").read_text() == "A"
                assert not json.loads(invoke([*gc, "--apply"]).stdout)["applied"]
                assert ctl("is-active", unit) == "active"
                assert life == (root / "lifecycle").read_text().splitlines()
            evidence = {"scenario": kind, "result": result["phase"], "lifecycle": life,
                        "phases": [ev["phase"] for ev in result["history"]],
                        "rollback_applied": result.get("rollback_applied"),
                        "service_healthy": result.get("service_healthy"),
                        "watchdog": result.get("rollback_reason")}
            print(json.dumps(evidence), flush=True)
        finally:
            if process and process.poll() is None:
                process.kill()
                process.wait()
            j = get_journal()
            if j:
                name = f"octopus-guard-{j['pair_id']}"
                ctl("disable", "--runtime", "--now", name + ".timer", check=False)
                ctl("stop", name + ".service", check=False)
                for ext in (".timer", ".service"):
                    (runtime / (name + ext)).unlink(missing_ok=True)
            ctl("stop", unit, check=False)
            drop = runtime / f"{unit}.d/50-octopus-paired.conf"
            drop.unlink(missing_ok=True)
            if drop.parent.exists():
                drop.parent.rmdir()
            unit_path.unlink(missing_ok=True)
            ctl("daemon-reload")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--swap-helper", type=Path, required=True)
    parser.add_argument("--scenario", choices=("happy", "smoke-fail", "sigkill", "crash-loop", "incomplete"), action="append")
    args = parser.parse_args()
    runtime = Path(os.environ["XDG_RUNTIME_DIR"]) / "systemd/user"
    assert os.environ["DBUS_SESSION_BUS_ADDRESS"] == f"unix:path=/run/user/{os.getuid()}/bus"
    assert runtime == Path(f"/run/user/{os.getuid()}/systemd/user")
    runtime.mkdir(parents=True, exist_ok=True)
    for kind in args.scenario or ("happy", "smoke-fail", "sigkill", "crash-loop", "incomplete"):
        scenario(kind, args.swap_helper.resolve(strict=True), runtime)


if __name__ == "__main__":
    main()
