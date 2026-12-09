// The fixture server of the end-to-end run, on 127.0.0.1, in memory:
//
//   /osv/<ecosystem>/all.zip   OSV dumps fastvuln-build builds the bundle from
//   /v2/...                    an anonymous OCI registry the bundle is published to
//   /npm/<name>                an npm registry (packuments and tarballs)
//   /simple/<name>/            a PyPI simple index (PEP 503) with wheels
//
// Every package is also a command of its own name (an npm bin, a Python
// console script) that prints the name, so npx and uvx have something to run.
//
// Nothing reaches the internet: every package the managers install, and the
// database itself, comes from here.
import { createHash } from "node:crypto";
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
  ];
}

const sha = (alg: string, data: Uint8Array, encoding: "hex" | "base64" | "base64url") =>
  createHash(alg).update(data).digest(encoding);

type NpmVersion = { tarball: Uint8Array; manifest: Record<string, unknown> };

const npmManifest = (name: string) => ({ name, version: VERSION, main: "index.js", bin: { [name]: "cli.js" } });

function npmTarball(name: string): Uint8Array {
  return tgz([
    { name: "package/package.json", data: JSON.stringify(npmManifest(name)) },
    { name: "package/index.js", data: `module.exports = ${JSON.stringify(name)};\n` },
    { name: "package/cli.js", data: `#!/usr/bin/env node\nconsole.log(${JSON.stringify("ran " + name)});\n` },
  ]);
}

function wheel(name: string): { file: string; data: Uint8Array } {
  const mod = name.replaceAll("-", "_");
  const info = `${mod}-${VERSION}.dist-info`;
  const files: Record<string, string> = {
    [`${mod}/__init__.py`]: `NAME = ${JSON.stringify(name)}\n\n\ndef main():\n    print("ran " + NAME)\n`,
    [`${info}/METADATA`]: `Metadata-Version: 2.1\nName: ${name}\nVersion: ${VERSION}\n`,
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
  return { file: `${mod}-${VERSION}-py3-none-any.whl`, data: zip(Object.entries(files).map(([name, data]) => ({ name, data }))) };
}

// served lists the package files (npm tarballs, wheels) handed out so far,
// by file name: a test that says "nothing was downloaded" reads it.
export type Server = {
  url: string;
  stop: () => void;
  feedDown: (down: boolean) => void;
  feed304s: () => number;
  feedRequests: () => number;
  served: () => string[];
};

// startServer serves the fixtures; extraNpm adds packed tarballs (the Bun
// scanner and its client), keyed by package name.
export function startServer(extraNpm: Record<string, { version: string; tarball: Uint8Array; dependencies?: Record<string, string> }> = {}): Server {
  const osv = { npm: zip(osvRecords("npm").map((r) => ({ name: `${r.id}.json`, data: JSON.stringify(r) }))), PyPI: zip(osvRecords("PyPI").map((r) => ({ name: `${r.id}.json`, data: JSON.stringify(r) }))) };
  const npm = new Map<string, Map<string, NpmVersion>>();
  for (const name of Object.values(PACKAGES)) {
    npm.set(name, new Map([[VERSION, { tarball: npmTarball(name), manifest: npmManifest(name) }]]));
  }
  for (const [name, { version, tarball, dependencies }] of Object.entries(extraNpm)) {
    npm.set(name, new Map([[version, { tarball, manifest: { name, version, dependencies } }]]));
  }
  const wheels = new Map<string, { file: string; data: Uint8Array }>(Object.values(PACKAGES).map((n) => [n, wheel(n)]));
  const files = new Map([...wheels.values()].map((w) => [w.file, w.data]));
  // OCI: blobs and manifests by digest, tags by repo:tag.
  const blobs = new Map<string, Uint8Array>();
  const manifests = new Map<string, Uint8Array>();
  const tags = new Map<string, string>();
  let uploads = 0;
  let feedDown = false;
  let feed304s = 0;
  let feedRequests = 0;
  const served: string[] = [];

  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(req) {
      const url = new URL(req.url);
      const path = decodeURIComponent(url.pathname);
      const base = `http://${url.host}`;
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
        if (v) served.push(path.split("/").pop()!);
        return v ? new Response(v.tarball) : new Response("not found", { status: 404 });
      }
      if ((m = match(/^\/npm\/((?:@[^/]+\/)?[^/]+)\/?$/))) {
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
        return Response.json({ name: m[1], "dist-tags": { latest }, versions: out });
      }
      if (path === "/simple/" || path === "/simple") {
        return html([...wheels.keys()].map((n) => `<a href="/simple/${n}/">${n}</a>`));
      }
      if ((m = match(/^\/simple\/([^/]+)\/?$/))) {
        const name = m[1].toLowerCase().replaceAll(/[-_.]+/g, "-");
        const w = wheels.get(name);
        if (!w) return new Response("not found", { status: 404 });
        return html([`<a href="${base}/files/${w.file}#sha256=${sha("sha256", w.data, "hex")}">${w.file}</a>`]);
      }
      if ((m = match(/^\/files\/(.+)$/))) {
        const f = files.get(m[1]);
        if (!f) return new Response("not found", { status: 404 });
        served.push(m[1]);
        // As files.pythonhosted.org answers: pip keeps a file in its cache
        // only when the response says it may.
        return new Response(f, { headers: { "Cache-Control": "max-age=365000000, immutable, public" } });
      }
      return new Response("not found", { status: 404 });
    },
  });
  return {
    url: `http://127.0.0.1:${server.port}`,
    feedDown: (down) => { feedDown = down; },
    feed304s: () => feed304s,
    feedRequests: () => feedRequests,
    stop: () => server.stop(true),
    served: () => [...served],
  };
}

function html(links: string[]): Response {
  return new Response(`<!DOCTYPE html><html><body>\n${links.join("<br>\n")}\n</body></html>\n`, { headers: { "Content-Type": "text/html" } });
}
