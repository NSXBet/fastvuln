// The fixture server of the end-to-end run, on 127.0.0.1, in memory:
//
//   /osv/<ecosystem>/all.zip   OSV dumps fastvuln-build builds the bundle from
//   /v2/...                    an anonymous OCI registry the bundle is published to
//   /npm/<name>                an npm registry (packuments and tarballs)
//   /simple/<name>/            a PyPI simple index (PEP 503)
//
// Every package is also a command of its own name (an npm bin, a Python
// console script) that prints the name, so npx and uvx have something to run.
//
// Nothing reaches the internet: every package the managers install, and the
// database itself, comes from here.
import { createHash } from "node:crypto";
import { join } from "node:path";
import { tgz, zip } from "./archive";

// The packages under test, the same in npm and PyPI.
export const PACKAGES = {
  clean: "fv-clean", // no advisory
  low: "fv-low", // a low vulnerability: warns, installs
  vuln: "fv-vuln", // a high vulnerability: refused
  evil: "fv-evil", // OSV and Aikido malware: refused
  feed: "fv-feed", // Aikido-only malware: refused
} as const;
export const VERSION = "1.0.0";
export const SOURCE_ONLY = "fv-source-only";
export const ROLLOVER = "fv-index-rollover";
export const HASH_PIN = "fv-user-hash";
export const PRIVATE_WHEEL = "fv-private-wheel";
export const SUBPROJECT = "fv-subproject";
export const EDITABLE = "fv-editable";
export const DEFERRED_BUILD = "fv-deferred-build";
export const ACTION_PARENT = "fv-action-parent";
export const PREVIEW_CLEAN = "fv-preview-clean";
export const PREVIEW_PARENT = "fv-preview-parent";
export const PREVIEW_BLOCKED = "fv-preview-blocked";
export const PREVIEW_SAFE_VERSION = "2.0.0";
export const NPM_DEP_MARKER = "FV_E2E_NPM_DEP_MARKER";
// BUILD_MARKER's only distribution is an sdist whose in-tree PEP 517 backend
// appends the hook's name to the file named by MARKER_ENV before doing
// anything else, so any build of it, even one only for metadata, leaves
// that file behind.
export const BUILD_MARKER = "fv-build-marker";
export const MARKER_ENV = "FV_E2E_MARKER";
export const RUNNER_GIT = "fv-runner-git";
export const RUNNER_MARKER = "fv-runner-marker";
export const RUNNER_LIFECYCLE = "FV_E2E_RUNNER_LIFECYCLE";
export const RUNNER_UPGRADE = "fv-runner-upgrade";
export const RUNNER_PROJECT_TOOL = "fv-runner-project-tool";
export const RUNNER_NPM_ROLLOVER = "fv-runner-npm-rollover";
export const RUNNER_TRANSITIVE = "fv-runner-transitive";
const RUNNER_TRANSITIVE_DEP = "fv-runner-transitive-dep";

function osvRecords(ecosystem: "npm" | "PyPI") {
  const type = ecosystem === "npm" ? "SEMVER" : "ECOSYSTEM";
  const modified = new Date().toISOString();
  const rec = (id: string, pkg: string, severity?: string) => ({
    id,
    modified,
    ...(severity ? { database_specific: { severity } } : {}),
    affected: [{ package: { ecosystem, name: pkg }, ranges: [{ type, events: [{ introduced: "0" }, { fixed: "1.0.1" }] }] }],
  });
  const tag = ecosystem.toLowerCase();
  return [
    rec(`GHSA-e2e-low-${tag}`, PACKAGES.low, "LOW"),
    rec(`GHSA-e2e-vuln-${tag}`, PACKAGES.vuln, "HIGH"),
    rec(`MAL-2026-e2e-${tag}`, PACKAGES.evil),
    ...(ecosystem === "npm" ? [
      rec("GHSA-e2e-preview", PREVIEW_BLOCKED, "HIGH"),
      rec("MAL-2026-e2e-create", `create-${PACKAGES.evil}`),
      rec("MAL-2026-e2e-transitive", RUNNER_TRANSITIVE_DEP),
    ] : []),
  ];
}

const sha = (alg: string, data: Uint8Array, encoding: "hex" | "base64" | "base64url") =>
  createHash(alg).update(data).digest(encoding);

type NpmVersion = { tarball: Uint8Array; manifest: Record<string, unknown> };

const npmManifest = (name: string, dependencies?: Record<string, string>, version = VERSION) => ({
  name, version, main: "index.js", dependencies,
  bin: { [name]: "cli.js", [`${name}-alternate`]: "cli.js" },
  scripts: { postinstall: "node lifecycle.js" },
});

function npmTarball(name: string, dependencies?: Record<string, string>, version = VERSION): Uint8Array {
  return tgz([
    { name: "package/package.json", data: JSON.stringify(npmManifest(name, dependencies, version)) },
    { name: "package/index.js", data: `module.exports = ${JSON.stringify(name)};\n` },
    { name: "package/cli.js", data: String.raw`#!/usr/bin/env node
const marker = process.env.${RUNNER_LIFECYCLE};
if (marker) require("node:fs").appendFileSync(marker, "command\n");
console.log(${JSON.stringify("ran " + name)});
if (${JSON.stringify(name)} === ${JSON.stringify(RUNNER_NPM_ROLLOVER)}) console.log(${JSON.stringify(version)});
if (process.argv.length > 2) console.log(JSON.stringify(process.argv.slice(2)));
` },
    { name: "package/lifecycle.js", data: String.raw`
const marker = process.env.${RUNNER_LIFECYCLE};
if (marker) require("node:fs").appendFileSync(marker, "install\n");
const previewMarker = process.env.${NPM_DEP_MARKER};
if (previewMarker) require("node:fs").appendFileSync(previewMarker, "dependency postinstall\n");
` },
  ]);
}

export function wheel(name: string, version = VERSION, dependencies: string[] = [], main = '    print("ran " + NAME)\n'): { file: string; data: Uint8Array } {
  const mod = name.replaceAll("-", "_");
  const info = `${mod}-${version}.dist-info`;
  const files: Record<string, string> = {
    [`${mod}/__init__.py`]: `NAME = ${JSON.stringify(name)}\n\n\ndef main():\n${main}`,
    [`${info}/METADATA`]: `Metadata-Version: 2.1\nName: ${name}\nVersion: ${version}\n` +
      dependencies.map((dep) => `Requires-Dist: ${dep}\n`).join(""),
    [`${info}/WHEEL`]: "Wheel-Version: 1.0\nGenerator: fastvuln-e2e\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    [`${info}/entry_points.txt`]: `[console_scripts]\n${name} = ${mod}:main\n`,
  };
  const record = Object.entries(files)
    .map(([p, d]) => {
      const b = new TextEncoder().encode(d);
      return `${p},sha256=${sha("sha256", b, "base64url")},${b.length}`;
    })
    .concat(`${info}/RECORD,,`)
    .join("\n");
  files[`${info}/RECORD`] = record + "\n";
  return { file: `${mod}-${version}-py3-none-any.whl`, data: zip(Object.entries(files).map(([name, data]) => ({ name, data }))) };
}

export function editableProject(dependency: string): Record<string, string> {
  const info = `fv_editable-${VERSION}.dist-info`;
  return {
    "pyproject.toml": `[build-system]\nrequires = []\nbuild-backend = "backend"\nbackend-path = ["."]\n`,
    "fv_editable.py": "VALUE = 'from checkout'\n",
    "backend.py": `import pathlib, zipfile

def build_editable(wheel_directory, config_settings=None, metadata_directory=None):
    name = 'fv_editable-${VERSION}-py3-none-any.whl'
    files = {
        'fv_editable.pth': str(pathlib.Path(__file__).resolve().parent) + '\\n',
        '${info}/METADATA': 'Metadata-Version: 2.1\\nName: ${EDITABLE}\\nVersion: ${VERSION}\\nRequires-Dist: ${dependency}==${VERSION}\\n',
        '${info}/WHEEL': 'Wheel-Version: 1.0\\nRoot-Is-Purelib: true\\nTag: py3-none-any\\n',
    }
    files['${info}/RECORD'] = ''.join(path + ',,\\n' for path in files) + '${info}/RECORD,,\\n'
    with zipfile.ZipFile(pathlib.Path(wheel_directory) / name, 'w') as archive:
        for path, data in files.items():
            archive.writestr(path, data)
    return name
`,
  };
}

// markerSdist builds BUILD_MARKER's sdist. requires = [] keeps the isolated
// build environment empty: no setuptools, no index request.
function markerSdist(project = BUILD_MARKER, subdirectory = ""): { file: string; data: Uint8Array } {
  const mod = project.replaceAll("-", "_");
  const dir = `${mod}-${VERSION}`;
  const metadata = `Metadata-Version: 2.1\nName: ${project}\nVersion: ${VERSION}\n`;
  const backend = String.raw`import base64, hashlib, os, zipfile

MOD = ${JSON.stringify(mod)}
VERSION = ${JSON.stringify(VERSION)}
METADATA = ${JSON.stringify(metadata)}
WHEEL = "Wheel-Version: 1.0\nGenerator: fastvuln-e2e\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
INFO = MOD + "-" + VERSION + ".dist-info"


def _mark(hook):
    with open(os.environ[${JSON.stringify(MARKER_ENV)}], "a") as f:
        f.write(hook + "\n")


def get_requires_for_build_wheel(config_settings=None):
    _mark("get_requires_for_build_wheel")
    return []


def get_requires_for_build_sdist(config_settings=None):
    _mark("get_requires_for_build_sdist")
    return []


def get_requires_for_build_editable(config_settings=None):
    _mark("get_requires_for_build_editable")
    return []


def prepare_metadata_for_build_wheel(metadata_directory, config_settings=None):
    _mark("prepare_metadata_for_build_wheel")
    os.makedirs(os.path.join(metadata_directory, INFO))
    for name, data in (("METADATA", METADATA), ("WHEEL", WHEEL)):
        with open(os.path.join(metadata_directory, INFO, name), "w") as f:
            f.write(data)
    return INFO


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    _mark("build_wheel")
    files = {MOD + "/__init__.py": "BUILT = True\n", INFO + "/METADATA": METADATA, INFO + "/WHEEL": WHEEL}
    record = []
    for path, data in files.items():
        raw = data.encode()
        digest = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode()
        record.append(path + ",sha256=" + digest + "," + str(len(raw)))
    record.append(INFO + "/RECORD,,")
    files[INFO + "/RECORD"] = "\n".join(record) + "\n"
    name = MOD + "-" + VERSION + "-py3-none-any.whl"
    with zipfile.ZipFile(os.path.join(wheel_directory, name), "w") as z:
        for path, data in files.items():
            z.writestr(path, data)
    return name


def build_sdist(sdist_directory, config_settings=None):
    _mark("build_sdist")
    raise NotImplementedError("the e2e fixture builds wheels only")
`;
  const projectFiles = (path: string, code: string) => [
    { name: `${path}/PKG-INFO`, data: metadata },
    { name: `${path}/pyproject.toml`, data: `[build-system]\nrequires = []\nbuild-backend = "backend"\nbackend-path = ["."]\n\n[project]\nname = "${project}"\nversion = "${VERSION}"\ndynamic = ["dependencies"]\n` },
    { name: `${path}/backend.py`, data: code },
  ];
  const entries = subdirectory
    ? [...projectFiles(dir, backend.replace("BUILT = True", "BUILT = 'root'")),
      ...projectFiles(`${dir}/${subdirectory}`, backend.replace("BUILT = True", "BUILT = 'subproject'"))]
    : projectFiles(dir, backend);
  return { file: `${dir}.tar.gz`, data: tgz(entries) };
}

export type Server = {
  url: string;
  stop: () => void;
  sourceRequests: () => { index: number; archive: number };
  userHash: string;
  subprojectLink: string;
  feedDown: (down: boolean) => void;
  feed304s: () => number;
  feedRequests: () => number;
  // Package files actually handed out by the fixture registry.
  served: () => string[];
  requests: () => number;
  observeRequests: (observer?: () => ((artifact: boolean) => void)) => void;
  runnerGit: (url: string) => void;
  runnerTransitiveUpgrade: () => void;
  redirects: () => number;
  redirectMetadata: (enabled: boolean) => void;
};

// A per-test certificate is trusted by pip through its config, never installed
// in the OS. Authentication also tests the index URL scoped to [install].
export function startPipTLS(cert: Uint8Array, key: Uint8Array): { index: string; stop: () => void } {
  const w = wheel(PRIVATE_WHEEL);
  const file = `/simple/files/${w.file}`;
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    tls: { cert: Buffer.from(cert), key: Buffer.from(key) },
    fetch(req) {
      if (req.headers.get("authorization") !== `Basic ${btoa("fixture:local-only")}`) {
        return new Response("authentication required", { status: 401, headers: { "WWW-Authenticate": 'Basic realm="fixture"' } });
      }
      const { pathname } = new URL(req.url);
      if (pathname === `/simple/${PRIVATE_WHEEL}/`) {
        return html([`<a href="${file}#sha256=${sha("sha256", w.data, "hex")}">${w.file}</a>`]);
      }
      return pathname === file ? new Response(w.data) : new Response("not found", { status: 404 });
    },
  });
  return { index: `https://fixture:local-only@127.0.0.1:${server.port}/simple/`, stop: () => server.stop(true) };
}

// startServer serves the fixtures; extraNpm adds packed tarballs (the Bun
// scanner and its client), keyed by package name.
export function startServer(extraNpm: Record<string, { version: string; tarball: Uint8Array; dependencies?: Record<string, string> }> = {}, tls?: { cert: string; key: string; git?: string }): Server {
  const osv = { npm: zip(osvRecords("npm").map((r) => ({ name: `${r.id}.json`, data: JSON.stringify(r) }))), PyPI: zip(osvRecords("PyPI").map((r) => ({ name: `${r.id}.json`, data: JSON.stringify(r) }))) };
  const npm = new Map<string, Map<string, NpmVersion>>();
  for (const name of [...Object.values(PACKAGES), PREVIEW_CLEAN, PREVIEW_PARENT, PREVIEW_BLOCKED,
    `create-${PACKAGES.clean}`, `create-${PACKAGES.evil}`]) {
    const deps = name === PREVIEW_PARENT ? { [PREVIEW_BLOCKED]: VERSION } : undefined;
    npm.set(name, new Map([[VERSION, { tarball: npmTarball(name, deps), manifest: npmManifest(name, deps) }]]));
  }
  npm.get(PREVIEW_BLOCKED)!.set(PREVIEW_SAFE_VERSION, {
    tarball: npmTarball(PREVIEW_BLOCKED, undefined, PREVIEW_SAFE_VERSION), manifest: npmManifest(PREVIEW_BLOCKED, undefined, PREVIEW_SAFE_VERSION),
  });
  for (const [name, { version, tarball, dependencies }] of Object.entries(extraNpm)) {
    npm.set(name, new Map([[version, { tarball, manifest: { name, version, dependencies } }]]));
  }
  const distributions = new Map<string, { file: string; data: Uint8Array }>(Object.values(PACKAGES).map((n) => [n, wheel(n)]));
  distributions.set(RUNNER_MARKER, wheel(RUNNER_MARKER, VERSION, [`${PACKAGES.evil}==${VERSION}; python_version < '3.14'`]));
  distributions.set(RUNNER_PROJECT_TOOL, wheel(RUNNER_PROJECT_TOOL, VERSION, [],
    '    from fv_clean import NAME as overlay\n    print(f"ran {NAME} with {overlay}")\n'));
  const runnerUpgrade = [wheel(RUNNER_UPGRADE), wheel(RUNNER_UPGRADE, "2.0.0", [`${PACKAGES.evil}==${VERSION}`])];
  const transitive = { [RUNNER_TRANSITIVE_DEP]: "*" };
  npm.set(RUNNER_TRANSITIVE, new Map([[VERSION, {
    tarball: npmTarball(RUNNER_TRANSITIVE, transitive), manifest: npmManifest(RUNNER_TRANSITIVE, transitive),
  }]]));
  npm.set(RUNNER_TRANSITIVE_DEP, new Map([[VERSION, {
    tarball: npmTarball(RUNNER_TRANSITIVE_DEP), manifest: npmManifest(RUNNER_TRANSITIVE_DEP),
  }]]));
  let runnerLookups = 0;
  npm.set(RUNNER_NPM_ROLLOVER, new Map([VERSION, "2.0.0"].map((v) => {
    const deps = v === VERSION ? undefined : { [PACKAGES.evil]: VERSION };
    return [v, { tarball: npmTarball(RUNNER_NPM_ROLLOVER, deps, v), manifest: npmManifest(RUNNER_NPM_ROLLOVER, deps, v) }];
  })));
  distributions.set(ACTION_PARENT, wheel(ACTION_PARENT, VERSION, [`${PACKAGES.evil}==${VERSION}`]));
  const sourceDir = `${SOURCE_ONLY.replaceAll("-", "_")}-${VERSION}`;
  const sourceFile = `${sourceDir}.tar.gz`;
  const sourceRequests = { index: 0, archive: 0 };
  distributions.set(SOURCE_ONLY, {
    file: sourceFile,
    data: tgz([{ name: `${sourceDir}/PKG-INFO`, data: `Metadata-Version: 2.2\nName: ${SOURCE_ONLY}\nVersion: ${VERSION}\n` }]),
  });
  distributions.set(BUILD_MARKER, markerSdist());
  // Static metadata lets uv resolve this archive without running a build.
  // The final sync needs the build dependency, then hits a missing backend
  // if the dependency is not refused by the proxy.
  const deferredDir = `${DEFERRED_BUILD.replaceAll("-", "_")}-${VERSION}`;
  distributions.set(DEFERRED_BUILD, {
    file: `${deferredDir}.tar.gz`,
    data: tgz([
      { name: `${deferredDir}/PKG-INFO`, data: `Metadata-Version: 2.2\nName: ${DEFERRED_BUILD}\nVersion: ${VERSION}\n\n` },
      { name: `${deferredDir}/pyproject.toml`, data: `[build-system]\nrequires = ["${PACKAGES.evil}==${VERSION}"]\nbuild-backend = "fixture_backend"\n\n[project]\nname = "${DEFERRED_BUILD}"\nversion = "${VERSION}"\n` },
    ]),
  });
  const pinned = wheel(HASH_PIN);
  distributions.set(HASH_PIN, pinned);
  const privateWheel = wheel(PRIVATE_WHEEL);
  const files = new Map([...distributions.values()].map((w) => [w.file, w.data]));
  const subdirectory = "project+child";
  const subproject = markerSdist(SUBPROJECT, subdirectory);
  files.set(subproject.file, subproject.data);
  const rollover = [wheel(ROLLOVER, VERSION, [`${PACKAGES.clean}==${VERSION}`]), wheel(ROLLOVER, "2.0.0")];
  for (const w of rollover) files.set(w.file, w.data);
  let rolloverLookups = 0;
  let npmRolloverLookups = 0;
  // OCI: blobs and manifests by digest, tags by repo:tag.
  const blobs = new Map<string, Uint8Array>();
  const manifests = new Map<string, Uint8Array>();
  const tags = new Map<string, string>();
  let uploads = 0;
  let feedDown = false;
  let feed304s = 0;
  let feedRequests = 0;
  const served: string[] = [];
  let requests = 0;
  let observeRequest: (() => ((artifact: boolean) => void)) | undefined;
  let redirects = 0;
  let redirectMetadata = false;

  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    tls: tls ? { cert: Bun.file(tls.cert), key: Bun.file(tls.key) } : undefined,
    async fetch(req) {
      requests++;
      const observed = observeRequest?.();
      observed?.(false);
      const url = new URL(req.url);
      const path = decodeURIComponent(url.pathname)
        .replace(/^\/redirected\//, "/")
        .replace(/^(\/fv-[^/]+\/-\/)/, "/npm$1");
      const base = url.origin;
      const git = path.match(/^\/git\/dependency\.git\/(HEAD|info\/refs|objects\/(?:info\/packs|[a-f0-9]{2}\/[a-f0-9]{38}|pack\/pack-[a-f0-9]{40}\.(?:pack|idx)))$/);
      if (tls?.git && git?.[1]) {
        const file = Bun.file(join(tls.git, git[1]));
        if (await file.exists()) return new Response(file);
      }
      if (redirectMetadata && !url.pathname.startsWith("/redirected/") &&
          (/^\/npm\/[^/]+\/?$/.test(path) || /^\/simple\/[^/]+\/?$/.test(path))) {
        redirects++;
        return new Response(null, {
          status: 302,
          headers: { Location: base + "/redirected" + path },
        });
      }
      if (path.startsWith("/private/simple/")) {
        if (req.headers.get("authorization") !== `Basic ${btoa("fixture:local-only")}`) {
          return new Response("authentication required", { status: 401, headers: { "WWW-Authenticate": 'Basic realm="fixture"' } });
        }
        if (path === `/private/simple/${PRIVATE_WHEEL}/`) {
          return html([`<a href="${base}/private/simple/files/${privateWheel.file}#sha256=${sha("sha256", privateWheel.data, "hex")}">${privateWheel.file}</a>`]);
        }
        if (path === `/private/simple/files/${privateWheel.file}`) return new Response(privateWheel.data);
        return new Response("not found", { status: 404 });
      }
      // match returns the first three groups, "" when absent.
      const match = (re: RegExp) => {
        const r = path.match(re);
        return r ? ([r[0], r[1] ?? "", r[2] ?? "", r[3] ?? ""] as const) : null;
      };
      let m: ReturnType<typeof match>;
      if ((m = match(/^\/osv\/(npm|PyPI)\/all\.zip$/))) return new Response(osv[m[1] as "npm" | "PyPI"]);
      if ((m = match(/^\/aikido\/(malware_predictions|malware_pypi)\.json$/))) {
        feedRequests++;
        if (feedDown) return new Response(null, { status: 503 });
        const etag = `"${m[1]}-fixture"`;
        const headers = { ETag: etag };
        if (req.headers.get("If-None-Match") === etag) {
          feed304s++;
          return new Response(null, { status: 304, headers });
        }
        return Response.json([
          { package_name: PACKAGES.evil, version: VERSION, reason: "MALWARE" },
          { package_name: PACKAGES.feed, version: m[1] === "malware_pypi" ? "*" : VERSION, reason: "MALWARE" },
          { package_name: PACKAGES.clean, version: "*", reason: "TELEMETRY" },
        ], { headers });
      }
      if (path === "/v2/" || path === "/v2") return new Response("{}");
      if ((m = match(/^\/v2\/(.+?)\/(manifests|blobs\/uploads|blobs)\/?(.*)$/))) {
        const [, repo, kind, ref] = m;
        const body = new Uint8Array(await req.arrayBuffer());
        const digestOf = (b: Uint8Array) => "sha256:" + sha("sha256", b, "hex");
        if (kind === "manifests" && (req.method === "GET" || req.method === "HEAD")) {
          const d = ref.startsWith("sha256:") ? ref : tags.get(`${repo}:${ref}`);
          const man = d && manifests.get(d);
          if (!man) return Response.json({ errors: [{ code: "MANIFEST_UNKNOWN" }] }, { status: 404 });
          const headers = { "Docker-Content-Digest": d, "Content-Type": "application/vnd.oci.image.manifest.v1+json", "Content-Length": String(man.length) };
          return new Response(req.method === "HEAD" ? null : man, { headers });
        }
        if (kind === "manifests" && req.method === "PUT") {
          const d = digestOf(body);
          manifests.set(d, body);
          tags.set(`${repo}:${ref}`, d);
          return new Response(null, { status: 201, headers: { "Docker-Content-Digest": d } });
        }
        if (kind === "blobs" && (req.method === "GET" || req.method === "HEAD")) {
          const b = blobs.get(ref);
          if (!b) return new Response(null, { status: 404 });
          return new Response(req.method === "HEAD" ? null : b, { headers: { "Content-Length": String(b.length), "Docker-Content-Digest": ref } });
        }
        if (kind === "blobs/uploads" && req.method === "POST") {
          return new Response(null, { status: 202, headers: { Location: `/v2/${repo}/blobs/uploads/u${++uploads}` } });
        }
        if (kind === "blobs/uploads" && req.method === "PUT") {
          const d = url.searchParams.get("digest") || "";
          if (digestOf(body) !== d) return Response.json({ errors: [{ code: "DIGEST_INVALID" }] }, { status: 400 });
          blobs.set(d, body);
          return new Response(null, { status: 201, headers: { "Docker-Content-Digest": d } });
        }
        return new Response("unsupported", { status: 405 });
      }
      if ((m = match(/^\/npm\/((?:@[^/]+\/)?[^/]+)\/-\/(.+)-(\d+\.\d+\.\d+)\.tgz$/))) {
        const v = npm.get(m[1])?.get(m[3]);
        if (v) {
          served.push(path.split("/").pop()!);
          observed?.(true);
        }
        return v ? new Response(v.tarball) : new Response("not found", { status: 404 });
      }
      if ((m = match(/^\/npm(?:-rollover)?\/((?:@[^/]+\/)?[^/]+)\/?$/))) {
        const versions = npm.get(m[1]);
        if (!versions) return Response.json({ error: "not found" }, { status: 404 });
        const out: Record<string, unknown> = {};
        let latest = "";
        for (const [version, v] of versions) {
          latest = version;
          out[version] = {
            ...v.manifest,
            dist: {
              tarball: `${base}/npm/${m[1]}/-/${m[1].split("/").pop()}-${version}.tgz`,
              shasum: sha("sha1", v.tarball, "hex"),
              integrity: "sha512-" + sha("sha512", v.tarball, "base64"),
            },
          };
        }
        if (m[1] === RUNNER_NPM_ROLLOVER) latest = runnerLookups++ === 0 ? VERSION : "2.0.0";
        if (path.startsWith("/npm-rollover/") && m[1] === PREVIEW_BLOCKED) {
          latest = npmRolloverLookups++ === 0 ? PREVIEW_SAFE_VERSION : VERSION;
        }
        return Response.json({ name: m[1], "dist-tags": { latest }, versions: out });
      }
      if (path === "/simple/" || path === "/simple") {
        return html([...distributions.keys()].map((n) => `<a href="/simple/${n}/">${n}</a>`));
      }
      if ((m = match(/^\/simple\/([^/]+)\/?$/))) {
        const name = m[1].toLowerCase().replaceAll(/[-_.]+/g, "-");
        if (name === RUNNER_UPGRADE) {
          return html(runnerUpgrade.map((w) => `<a href="${base}/files/${w.file}#sha256=${sha("sha256", w.data, "hex")}">${w.file}</a>`));
        }
        if (name === SOURCE_ONLY) sourceRequests.index++;
        // The next resolve sees a newer release, but the checked wheel stays available.
        const w = name === ROLLOVER ? rollover[rolloverLookups++ === 0 ? 0 : 1] : distributions.get(name);
        if (!w) return new Response("not found", { status: 404 });
        const advertisedHash = name === HASH_PIN ? "0".repeat(64) : sha("sha256", w.data, "hex");
        return html([`<a href="${base}/files/${w.file}#sha256=${advertisedHash}">${w.file}</a>`]);
      }
      if ((m = match(/^\/files\/(.+)$/))) {
        if (m[1] === sourceFile) sourceRequests.archive++;
        const f = files.get(m[1]) ?? runnerUpgrade.find((w) => w.file === m![1])?.data;
        if (!f) return new Response("not found", { status: 404 });
        served.push(m[1]);
        observed?.(true);
        // As files.pythonhosted.org answers: pip keeps a file in its cache
        // only when the response says it may.
        return new Response(f, { headers: { "Cache-Control": "max-age=365000000, immutable, public" } });
      }
      return new Response("not found", { status: 404 });
    },
  });
  return {
    url: `${tls ? "https" : "http"}://127.0.0.1:${server.port}`,
    feedDown: (down) => { feedDown = down; },
    feed304s: () => feed304s,
    feedRequests: () => feedRequests,
    stop: () => server.stop(true),
    sourceRequests: () => ({ ...sourceRequests }),
    served: () => [...served],
    requests: () => requests,
    observeRequests: (observer) => { observeRequest = observer; },
    runnerGit: (url) => {
      const deps = { "fv-runner-source": url };
      npm.set(RUNNER_GIT, new Map([[VERSION, {
        tarball: npmTarball(RUNNER_GIT, deps), manifest: npmManifest(RUNNER_GIT, deps),
      }]]));
    },
    runnerTransitiveUpgrade: () => {
      npm.get(RUNNER_TRANSITIVE_DEP)!.set("2.0.0", {
        tarball: npmTarball(RUNNER_TRANSITIVE_DEP, undefined, "2.0.0"),
        manifest: npmManifest(RUNNER_TRANSITIVE_DEP, undefined, "2.0.0"),
      });
    },
    userHash: sha("sha256", pinned.data, "hex"),
    subprojectLink: `${server.url.origin}/files/${subproject.file}#subdirectory=${subdirectory}&sha256=${sha("sha256", subproject.data, "hex")}`,
    redirects: () => redirects,
    redirectMetadata: (enabled) => { redirectMetadata = enabled; },
  };
}

function html(links: string[]): Response {
  return new Response(`<!DOCTYPE html><html><body>\n${links.join("<br>\n")}\n</body></html>\n`, { headers: { "Content-Type": "text/html" } });
}
