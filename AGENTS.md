# AGENTS.md

This repository is **public**. Everything pushed is published for good: file
contents, commit messages, PR and issue text, CI logs, artifacts and release
notes. Forks, the Go module proxy, the npm registry and search caches keep
copies, so a later rewrite does not take it back. Write every change as if a
stranger reads it.

## Before every push

Run `mise run public-check` (CI runs the same `scripts/public-check.sh` on
every push and PR). It fails on tracked binaries outside small `testdata/`
fixtures, registry URLs in `bun.lock`, e-mail addresses and local machine
paths.

## Publishable by construction

- **Public names.** Docs, comments, test data, commit messages and PR text
  name only public things: this repo, public projects, OSV, papers. Describe
  a private consumer by its use ("a service that gates package installs"),
  and keep hostnames, private repository names, cluster and account names,
  tickets, costs and people out. Examples use reserved names:
  `example.com`, `*.example`, `*.test`, `/home/u`.
- **Text only.** Track source, docs and small text fixtures. Build outputs
  (`dist/`, the `fastvuln` and `fastvuln-build` binaries, `*.test`) stay
  ignored; generate large test data in the test.
- **Lockfile.** Install JS dependencies against the public npm registry:
  `NPM_CONFIG_REGISTRY=https://registry.npmjs.org/ BUN_CONFIG_REGISTRY=https://registry.npmjs.org/ bun install`.
  A `bun.lock` written through any other registry carries its URLs.
- **Advisory data.** OSV records keep their upstream terms. The Aikido feed
  is treated as non-redistributable: no Aikido records in fixtures, bundles,
  releases or docs; each machine downloads it from Aikido.
- **Secrets in CI.** Workflows that run on `pull_request` run fork code with
  a read-only token and no secrets. Publishing jobs run only on `main`, tags,
  schedules or `workflow_dispatch`; keep `pull_request_target` out.
- **Agent tooling.** git notes stay out of the published history. `git-ai`
  pushes `refs/notes/ai` after every push whatever its config says, so the
  `purge-notes` workflow deletes `refs/notes/*` a minute after each push to
  `main` and every 30 minutes. Keep prompts out of those notes in the
  meantime: `git-ai config --add exclude_prompts_in_repositories "https://github.com/NSXBet/fastvuln*"`.
  Plans, handoffs and research notes live outside the repository
  (`docs/plans/` is ignored).

## Workflow

Dev loop, layout and commit style are in [CONTRIBUTING.md](CONTRIBUTING.md);
releases in [docs/releasing.md](docs/releasing.md).
`scripts/test/workflows.test.ts` holds workflows to pinned runners, actions
by commit and tools at exact versions.
