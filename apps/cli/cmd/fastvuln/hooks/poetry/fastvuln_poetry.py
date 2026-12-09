"""fastvuln Poetry plugin, installed by `fastvuln hook install poetry`.

Every package Poetry is about to install or update is checked against the
local fastvuln database before anything is downloaded: the plugin wraps the
installer's Executor.execute, which every command that installs goes
through (install, add, update, sync, lock --install...). One
`fastvuln check --stdin --sync` call checks the whole batch; it syncs the
database first when it is due.

Blocks (the command fails, nothing installed): malware; a vulnerability at
or above FASTVULN_FATAL_SEVERITY (default high; "none" only warns); no
database, or one without PyPI; a stale database (FASTVULN_ALLOW_STALE=1
only warns); and fastvuln itself failing. Lower vulnerabilities warn.
FASTVULN_BIN, FASTVULN_MAX_AGE, FASTVULN_SYNC=0, FASTVULN_SYNC_TIMEOUT and
FASTVULN_CACHE_DIR are read as by the Bun scanner; FASTVULN_HOOK=0 turns the
plugin off for one command.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

from poetry.plugins.application_plugin import ApplicationPlugin

BIN = os.environ.get("FASTVULN_BIN") or "{{.Bin}}"
RANK = {"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
TIMEOUT_S = 30  # the sync in front of the check takes at most 20 s


class FastvulnBlocked(RuntimeError):
    pass


def _flag(name: str, values: tuple[str, ...]) -> bool:
    return os.environ.get(name, "") in values


def queries(operations) -> list[dict]:
    """The registry packages an operation list would install, once each."""
    out, seen = [], set()
    for op in operations:
        if getattr(op, "skipped", False) or op.job_type not in ("install", "update"):
            continue
        pkg = op.target_package if op.job_type == "update" else op.package
        # git, url, file and directory packages are not registry versions.
        if pkg.source_type not in (None, "", "legacy"):
            continue
        key = (pkg.name, str(pkg.version))
        if key in seen:
            continue
        seen.add(key)
        out.append({"ecosystem": "PyPI", "name": pkg.name, "version": str(pkg.version)})
    return out


def check(qs: list[dict], warn) -> None:
    args = [BIN, "check", "--stdin", "--json", "--trigger", "install:poetry"]
    if not _flag("FASTVULN_SYNC", ("0", "false", "no")):
        args.append("--sync")
        if os.environ.get("FASTVULN_SYNC_TIMEOUT"):
            args += ["--sync-timeout", os.environ["FASTVULN_SYNC_TIMEOUT"]]
    if os.environ.get("FASTVULN_MAX_AGE"):
        args += ["--max-age", os.environ["FASTVULN_MAX_AGE"]]
    try:
        proc = subprocess.run(args, input=json.dumps(qs), capture_output=True, text=True, timeout=TIMEOUT_S)
    except FileNotFoundError:
        raise FastvulnBlocked(f"fastvuln: cannot run {BIN} (set FASTVULN_BIN)")
    except subprocess.TimeoutExpired:
        raise FastvulnBlocked(f"fastvuln: no answer within {TIMEOUT_S} s")
    try:
        report = json.loads(proc.stdout)
    except ValueError:
        raise FastvulnBlocked(f"fastvuln check failed (exit {proc.returncode}): {proc.stderr.strip()[:300]}")

    for line in proc.stderr.splitlines():
        if line.startswith(("fastvuln: suppressed ", "fastvuln: aikido ", "aikido: sync failed:")):
            warn(line)
    sync = report.get("sync") or {}
    if sync.get("error"):
        warn(f"fastvuln: sync failed ({sync['error']}); checking against the installed database")
    db = report["database"]
    missing_osv = "fastvuln: no local database; run `fastvuln sync`" if db["status"] == "missing" else ""
    if db["status"] == "stale":
        age = db.get("age_seconds")
        msg = f"fastvuln: vulnerability database is stale (verified {round(age / 3600) if age is not None else '?'}h ago); run `fastvuln sync`"
        if not _flag("FASTVULN_ALLOW_STALE", ("1", "true", "yes")):
            raise FastvulnBlocked(msg)
        warn(msg + " (FASTVULN_ALLOW_STALE is set)")

    threshold = os.environ.get("FASTVULN_FATAL_SEVERITY") or "high"
    blocked = []
    for r in report["results"]:
        if not missing_osv and r.get("reason") == "no_database":
            missing_osv = "fastvuln: the local database has no PyPI data; sync from a stream that publishes PyPI"
        for f in r.get("findings") or []:
            fatal = f["kind"] == "malware" or (threshold != "none" and RANK.get(f["severity"], 0) >= RANK.get(threshold, 3))
            kind = "malicious package" if f["kind"] == "malware" else f"{f['severity']} vulnerability"
            ident = f["ids"][0]
            link = "" if ident == "AIKIDO-MALWARE" else f" https://osv.dev/vulnerability/{ident}"
            what = f"{kind} in {r['name']}=={r['version']}: {ident}{link}"
            if fatal:
                blocked.append(what)
            else:
                warn(f"fastvuln: {what}")
    if blocked:
        findings = "fastvuln blocked the install:\n  " + "\n  ".join(blocked)
        raise FastvulnBlocked(findings + "\n" + missing_osv if missing_osv else findings)
    if missing_osv:
        raise FastvulnBlocked(missing_osv)


def _warn(msg: str) -> None:
    print(msg, file=sys.stderr)


class FastvulnPlugin(ApplicationPlugin):
    def activate(self, application) -> None:
        if _flag("FASTVULN_HOOK", ("0", "false", "no")):
            return
        from poetry.installation.executor import Executor

        if getattr(Executor.execute, "_fastvuln", False):
            return
        original = Executor.execute

        def execute(self, operations):
            qs = queries(operations)
            if qs:
                check(qs, _warn)
            return original(self, operations)

        execute._fastvuln = True
        Executor.execute = execute
