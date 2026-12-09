// fastvuln pnpm hook, written by `fastvuln hook install pnpm` and loaded by
// pnpm as its global pnpmfile (pnpm config get global-pnpmfile).
//
// Check eligible registry versions at pnpm's install callbacks. A
// refusal prevents linking that dependency. This is not a fetch boundary.
//   preResolution  eligible entries in the wanted lockfile
//   readPackage    eligible manifests as pnpm resolves them
// Local and other non-registry entries can be skipped.
// One `fastvuln check --serve` process answers the whole install (~15 us a
// package); it syncs the database first when it is due.
//
// Blocks (the install fails): malware; a vulnerability at or above
// FASTVULN_FATAL_SEVERITY (default high; "none" only warns); no database, or
// one without npm; a stale database (FASTVULN_ALLOW_STALE=1 only warns); and
// fastvuln itself failing. Lower vulnerabilities are printed as warnings.
// FASTVULN_BIN, FASTVULN_MAX_AGE, FASTVULN_SYNC=0, FASTVULN_SYNC_TIMEOUT and
// FASTVULN_CACHE_DIR are read as by the Bun scanner. FASTVULN_HOOK=0 turns
// the hook off for one command (pnpm --ignore-pnpmfile does too).
"use strict";

const { spawn } = require("node:child_process");

const BIN = process.env.FASTVULN_BIN || "{{.Bin}}";
const RANK = { unknown: 0, low: 1, medium: 2, high: 3, critical: 4 };
const fatalSeverity = process.env.FASTVULN_FATAL_SEVERITY || "high";
const off = (v) => v === "0" || v === "false" || v === "no";
const on = (v) => v === "1" || v === "true" || v === "yes";
const enabled = !off(process.env.FASTVULN_HOOK);
const REQUEST_TIMEOUT_MS = 10_000;
const START_TIMEOUT_MS = 30_000; // the sync in front of the first answer takes at most 20 s

// pnpm prints the error's stack: keep it to the message, the frames of this
// file only bury the advisory.
class FastvulnError extends Error {
  constructor(message) {
    super(message);
    this.stack = message;
  }
}

let server; // { ask(queries) -> Promise<report>, ready: Promise<report> }
const warned = new Set();

function start() {
  const args = ["check", "--serve", "--trigger", "install:pnpm"];
  if (!off(process.env.FASTVULN_SYNC)) {
    args.push("--sync");
    if (process.env.FASTVULN_SYNC_TIMEOUT) args.push("--sync-timeout", process.env.FASTVULN_SYNC_TIMEOUT);
  }
  if (process.env.FASTVULN_MAX_AGE) args.push("--max-age", process.env.FASTVULN_MAX_AGE);
  let child;
  try {
    child = spawn(BIN, args, { stdio: ["pipe", "pipe", "inherit"] });
  } catch (err) {
    throw new FastvulnError(`fastvuln: cannot run ${BIN}: ${err.message}`);
  }
  const pending = []; // FIFO of { resolve, reject, timer }
  let buf = "";
  let dead;
  // Keep pnpm alive only while an answer is pending: an idle server must not
  // hold the process open, and pnpm awaiting a hook must not exit early.
  const hold = () => {
    if (pending.length > 0) {
      child.ref();
      child.stdout.ref();
    } else {
      child.unref();
      child.stdout.unref();
      child.stdin.unref?.();
    }
  };
  const failAll = (err) => {
    dead = err;
    while (pending.length) {
      const p = pending.shift();
      clearTimeout(p.timer);
      p.reject(err);
    }
    hold();
  };
  child.on("error", (err) => failAll(new FastvulnError(`fastvuln: cannot run ${BIN}: ${err.message} (set FASTVULN_BIN)`)));
  child.on("exit", (code) => failAll(new FastvulnError(`fastvuln check --serve exited (${code}) before answering`)));
  child.stdin.on("error", () => {});
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    buf += chunk;
    for (let i = buf.indexOf("\n"); i >= 0; i = buf.indexOf("\n")) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      const p = pending.shift();
      if (!p) continue;
      clearTimeout(p.timer);
      try {
        const msg = JSON.parse(line);
        if (msg.error) p.reject(new FastvulnError(`fastvuln: ${msg.error}`));
        else p.resolve(msg);
      } catch (err) {
        p.reject(new FastvulnError(`fastvuln: unreadable answer: ${line.slice(0, 200)}`));
      }
    }
    hold();
  });
  const expect = (ms) =>
    new Promise((resolve, reject) => {
      if (dead) return reject(dead);
      const p = { resolve, reject };
      p.timer = setTimeout(() => {
        const i = pending.indexOf(p);
        if (i >= 0) pending.splice(i, 1);
        reject(new FastvulnError(`fastvuln: no answer within ${ms} ms`));
        child.kill("SIGKILL");
      }, ms);
      p.timer.unref?.();
      pending.push(p);
      hold();
    });
  const ready = expect(START_TIMEOUT_MS);
  return {
    ready,
    ask(queries) {
      const answer = expect(REQUEST_TIMEOUT_MS);
      child.stdin.write(JSON.stringify(queries) + "\n");
      return answer;
    },
  };
}

async function check(queries, log) {
  if (!server) server = start();
  const hello = await server.ready;
  if (hello.sync && hello.sync.error) warnOnce(log, `fastvuln: sync failed (${hello.sync.error}); checking against the installed database`);
  const db = hello.database;
  let missingOSV = db.status === "missing" ? "fastvuln: no local database; run `fastvuln sync`" : "";
  if (db.status === "stale") {
    const age = db.age_seconds !== undefined ? `${Math.round(db.age_seconds / 3600)}h` : "unknown";
    const msg = `fastvuln: vulnerability database is stale (verified ${age} ago); run \`fastvuln sync\``;
    if (!on(process.env.FASTVULN_ALLOW_STALE)) throw new FastvulnError(msg);
    warnOnce(log, `${msg} (FASTVULN_ALLOW_STALE is set)`);
  }
  if (queries.length === 0) {
    if (missingOSV) throw new FastvulnError(missingOSV);
    return;
  }
  const report = await server.ask(queries);
  const blocked = [];
  for (const r of report.results) {
    if (!missingOSV && r.reason === "no_database") {
      missingOSV = "fastvuln: the local database has no npm data; sync from a stream that publishes npm";
    }
    for (const f of r.findings || []) {
      const fatal = f.kind === "malware" || (fatalSeverity !== "none" && RANK[f.severity] >= (RANK[fatalSeverity] ?? 3));
      const id = f.ids[0];
      const link = id === "AIKIDO-MALWARE" ? "" : ` https://osv.dev/vulnerability/${encodeURIComponent(id)}`;
      const what = `${f.kind === "malware" ? "malicious package" : `${f.severity} vulnerability`} in ${r.name}@${r.version}: ${id}${link}`;
      if (fatal) blocked.push(what);
      else warnOnce(log, `fastvuln: ${what}`);
    }
  }
  if (blocked.length) {
    const findings = `fastvuln blocked the install:\n  ${blocked.join("\n  ")}`;
    throw new FastvulnError(missingOSV ? `${findings}\n${missingOSV}` : findings);
  }
  if (missingOSV) throw new FastvulnError(missingOSV);
}

function warnOnce(log, msg) {
  if (warned.has(msg)) return;
  warned.add(msg);
  (log || console.warn)(msg);
}

const SEMVER = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+-]*)?$/;

// Lockfile keys: "name@1.0.0" (v9), "/name@1.0.0(peer@2)" (v6), "/@scope/name@1.0.0".
function lockfileQueries(lockfile) {
  const out = [];
  const seen = new Set();
  for (const [key, entry] of Object.entries((lockfile && lockfile.packages) || {})) {
    const res = (entry && entry.resolution) || {};
    if (res.type || res.directory || res.repo) continue; // git, directory: not a registry version
    let k = key.startsWith("/") ? key.slice(1) : key;
    const paren = k.indexOf("(");
    if (paren > 0) k = k.slice(0, paren);
    const at = k.lastIndexOf("@");
    if (at <= 0) continue;
    const name = entry.name || k.slice(0, at);
    const version = entry.version || k.slice(at + 1);
    if (!SEMVER.test(version) || seen.has(`${name}@${version}`)) continue;
    seen.add(`${name}@${version}`);
    out.push({ ecosystem: "npm", name, version });
  }
  return out;
}

module.exports = {
  hooks: enabled
    ? {
        async preResolution(ctx) {
          await check(lockfileQueries(ctx.wantedLockfile), console.warn);
        },
        async readPackage(pkg, context) {
          // Registry manifests carry dist; the projects being installed do
          // not, and must not be checked as the public package of their name.
          if (pkg && pkg.dist && pkg.name && SEMVER.test(pkg.version || "")) {
            await check([{ ecosystem: "npm", name: pkg.name, version: pkg.version }], context && context.log);
          }
          return pkg;
        },
      }
    : {},
};
// Exported for tests.
module.exports._lockfileQueries = lockfileQueries;
