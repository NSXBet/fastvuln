// The "Beyond installs" examples of the landing page, highlighted at build
// time by the same renderer as the docs pages (a VitePress data loader).
import { createMarkdownRenderer, defineLoader } from "vitepress";

export interface Way {
  id: string;
  label: string;
  lang: string;
  /** The source, as it is copied. */
  code: string;
  /** The same source as highlighted markup (the inside of a code element). */
  html: string;
  note: string;
  link: { href: string; text: string };
}

const ways: Omit<Way, "html">[] = [
  {
    id: "ci",
    label: "CI gate",
    lang: "yaml",
    code: `- uses: actions/checkout@<commit>
# the gate reads the lockfile: nothing is installed yet
- uses: NSXBet/fastvuln@<commit>
  with:
    version: v1.2.3
# a refused dependency stops the job before this runs
- run: bun install --frozen-lockfile`,
    note: "The gate goes before the install, so no install script runs on a refused package.",
    link: { href: "/ci", text: "The CI guide has a full workflow" },
  },
  {
    id: "go",
    label: "Go SDK",
    lang: "go",
    code: `db, _ := fastvuln.Open(fastvuln.Options{})
_, _ = db.Sync(ctx, fastvuln.SyncOptions{})
found, _ := lockfile.Extract(ctx, ".")
report, _ := db.Check(ctx, found.Queries(),
    fastvuln.CheckOptions{Strict: true})
report.Skipped = found.Skipped
os.Exit(report.ExitCode())`,
    note: "The same report and exit code as the CLI, in-process.",
    link: { href: "/embed", text: "Embed it" },
  },
  {
    id: "ts",
    label: "TypeScript",
    lang: "ts",
    code: `const fastvuln = new Client();
const report = await fastvuln.scan(".", { strict: true, sync: true });
requireDatabase(report, { failOnStale: true });
process.exit(exitCode(report));`,
    note: "Typed results over the CLI, for Bun tooling (bring a runner for Node).",
    link: { href: "/embed#typescript", text: "TypeScript client" },
  },
];

declare const data: Way[];
export { data };

export default defineLoader({
  async load(): Promise<Way[]> {
    const md = await createMarkdownRenderer(process.cwd());
    return Promise.all(
      ways.map(async (w) => {
        const block = await md.renderAsync("```" + w.lang + "\n" + w.code + "\n```");
        const html = /<code[^>]*>([\s\S]*)<\/code>/.exec(block)?.[1];
        if (!html?.includes("--shiki-dark")) throw new Error(`the "${w.id}" example was not highlighted`);
        return { ...w, html };
      }),
    );
  },
});

