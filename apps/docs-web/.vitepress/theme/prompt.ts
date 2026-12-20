// The prompt the "Copy setup prompt" buttons put on the clipboard, for an AI
// coding agent working in someone's repository. Every command in it comes
// from the Quick start, Install hooks and Bun scanner pages; `site` is the
// address of the docs (origin and base, ending in a slash).

export function setupPrompt(site: string): string {
  return `Set up fastvuln in this project. fastvuln checks exact package versions against a local copy of the OSV advisory database and refuses malware and high or critical vulnerabilities before a package manager installs them.

Read ${site}llms.txt first, then the pages it links for Quick start (${site}quickstart.md) and Install hooks (${site}install-hooks.md). Use only the commands those pages give.

1. If \`fastvuln\` is not on PATH, install the CLI one of the ways the Quick start lists (the install script, Homebrew, mise, \`npm install -g fastvuln\` or \`go install\`). Pick the one that fits this machine.
2. Run \`fastvuln sync\` to download the database. Ask me before running \`fastvuln service install\`, which adds a background sync every 10 minutes.
3. Find the package managers this repository uses from its lockfiles and config (bun.lock, pnpm-lock.yaml, package-lock.json, uv.lock, poetry.lock, requirements.txt, composer.lock, mise.toml), and protect each one:
   - Bun: add \`@nsxbet/fastvuln-bun-scanner\` as a dev dependency first, then set \`scanner = "@nsxbet/fastvuln-bun-scanner"\` under \`[install.security]\` in bunfig.toml.
   - pnpm: \`fastvuln hook install pnpm\`.
   - npm, uv and pip: \`fastvuln shims install\`, then put the PATH line it prints in my shell profile.
   - Poetry: \`fastvuln hook install poetry\`.
   - Composer: \`fastvuln hook install composer\`.
   - If the project uses mise, follow ${site}mise.md instead, so the whole project is covered from mise.toml.
   The pnpm hook, the shims and the Poetry and Composer plugins change user-level config on this machine: tell me what each one changed.
4. Verify: \`fastvuln status\` shows a fresh database, and \`fastvuln scan .\` reads every lockfile. Exit code 0 is clean, 1 vulnerable or malicious, 2 no answer (never treat 2 as clean).

Report what you installed and changed, and any findings from the scan. Do not change dependency versions without asking me.
`;
}
