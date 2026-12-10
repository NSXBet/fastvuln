import { expect, test } from "bun:test";
import { checkBlock, checkDefaults, displayArg, recordRows, render, type Row } from "./contract";
import { proxyCommandIDs } from "./proxy-coverage";

const row: Row = {
  id: "one", argv: ["npm", "ci"], layer: "Action scan", scenario: "blocked lock",
  observed: "Install not invoked",
};
const block = (inner: string) =>
  "<!-- protection-contract:start -->\n\n" + inner + "\n<!-- protection-contract:end -->\n";

test("drift rejects a changed cell and missing or repeated markers", () => {
  const table = render([row], []);
  expect(() => checkBlock(block(table), table)).not.toThrow();
  expect(() => checkBlock(block(table.replace("npm ci", "npm install")), table))
    .toThrow("protection contract drift");
  expect(() => checkBlock(table, table)).toThrow("exactly one");
  expect(() => checkBlock(block(table) + block(table), table)).toThrow("exactly one");
});

test("full evidence rejects missing, duplicate, undeclared and failed observations", () => {
  expect(recordRows(["one"], [row])).toEqual([row]);
  expect(() => recordRows(["one", "two"], [row])).toThrow("missing: two");
  expect(() => recordRows(["one"], [row, row])).toThrow("duplicate: one");
  expect(() => recordRows(["one"], [row, { ...row, id: "other" }])).toThrow("undeclared: other");
  expect(() => recordRows(["one"], [{ ...row, failed: true }])).toThrow("failed: one");
});

test("an unproven invocation is never rendered as covered", () => {
  const table = render([row], [["npm install -g", "Bare global install"]]);
  expect(table).toContain("`npm ci`");
  expect(table).toContain("`npm install -g` | — | Bare global install | Unproven");
  expect(table).not.toContain("Covered");
});

test("proxy matrix rows omit non-commands and redact fixture origins", () => {
  expect(new Set(proxyCommandIDs).size).toBe(78);
  expect(proxyCommandIDs).not.toContain("proxy-matrix-npx-lockfile-install");
  expect(proxyCommandIDs).not.toContain("proxy-matrix-yarn-no-proxy-bypass");
  expect(displayArg("fv-evil@git+https://127.0.0.1:4567/git/dependency.git")).toBe("PACKAGE@GIT_URL");
  expect(displayArg("git+file:///tmp/fixture/dependency.git")).toBe("GIT_URL");
  expect(displayArg("fv-evil@https://127.0.0.1:4567/a.tgz")).toBe("PACKAGE@URL");
});

test("a documented default change needs a matching ADR and its evidence", async () => {
  const page = await Bun.file(new URL("../apps/docs-web/content/protection-contract.md", import.meta.url)).text();
  const changed = page.replace("| `FASTVULN_PROXY` | `off` |", "| `FASTVULN_PROXY` | `on` |");
  expect(() => checkDefaults(page, () => undefined)).not.toThrow();
  expect(() => checkDefaults(changed, () => undefined)).toThrow("FASTVULN_PROXY needs an ADR amendment");
  const cited = changed.replace("| `FASTVULN_PROXY` | `on` | ADR-0022 |", "| `FASTVULN_PROXY` | `on` | ADR-0023 |");
  expect(() => checkDefaults(cited, () => "# ADR-0023: Proxy default")).toThrow("matrix and marker evidence");
  const amendment = [
    "<!-- protection-default: FASTVULN_PROXY=on -->",
    "Preregistration commit: `" + "a".repeat(40) + "`",
    "Matrix evidence: comparison.md",
    "Marker evidence: observed-markers.json",
  ].join("\n");
  expect(() => checkDefaults(cited, (id) => id === "0023" ? amendment : undefined)).not.toThrow();
});
