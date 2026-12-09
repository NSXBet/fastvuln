import { readdirSync } from "node:fs";
import { join } from "node:path";

export const POETRY_VERSION = "2.5.3";

/** Serve predownloaded Poetry wheels as a loopback-only PEP 503 index. */
export function startWheelIndex(wheelhouse: string) {
  const files = new Map<string, string[]>();
  for (const file of readdirSync(wheelhouse)) {
    if (!/^[A-Za-z0-9_.+-]+\.whl$/.test(file)) continue;
    const project = file.split("-")[0]!.toLowerCase().replace(/[_.]+/g, "-");
    const list = files.get(project) ?? [];
    list.push(file);
    files.set(project, list);
  }
  if (!files.has("poetry") || !files.has("poetry-core")) {
    throw new Error("Poetry wheelhouse must contain poetry and poetry-core wheels");
  }
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    fetch(req) {
      const path = new URL(req.url).pathname;
      const project = /^\/simple\/([a-z0-9-]+)\/$/.exec(path)?.[1];
      if (project && files.has(project)) {
        const links = files.get(project)!.map((file) => `<a href="/simple/${project}/${file}">${file}</a>`);
        return new Response(`<html><body>${links.join("\n")}</body></html>`, { headers: { "Content-Type": "text/html" } });
      }
      const match = /^\/simple\/([a-z0-9-]+)\/([A-Za-z0-9_.+-]+\.whl)$/.exec(path);
      if (match && files.get(match[1]!)?.includes(match[2]!)) {
        return new Response(Bun.file(join(wheelhouse, match[2]!)));
      }
      return new Response("package not in fixture wheelhouse", { status: 404 });
    },
  });
  return { url: `http://127.0.0.1:${server.port}/simple/`, stop: () => server.stop(true) };
}
