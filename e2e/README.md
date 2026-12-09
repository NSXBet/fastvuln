# End-to-end run

Real package managers install from a local npm registry and a local PyPI
index while fastvuln checks every install against a database built and
published on the spot. Nothing under test comes from the internet.

```sh
mise run e2e                        # every manager on PATH
E2E_ONLY=npm,uv bun e2e/run.ts  # some of them
```

`run.ts` builds `fastvuln` and `fastvuln-build`, packs the Bun scanner and
its client, and starts `server.ts` on 127.0.0.1. That one process serves:

- OSV dumps (`/osv/<ecosystem>/all.zip`) for four packages, the same in
  npm and PyPI: `fv-clean` (no advisory), `fv-low` (low), `fv-vuln` (high)
  and `fv-evil` (malware);
- synthetic Aikido npm and PyPI lists with independent ETags and 304s,
  `fv-feed` (feed-only), `fv-evil` (overlap), and ignored telemetry;
- an OCI registry: `fastvuln-build build-full` builds the bundle from those
  dumps and `fastvuln-build publish` pushes it there, as the GitHub
  workflows do with GHCR;
- an npm registry and a PyPI simple index with those packages (and the
  packed Bun scanner).

The CLI is built with the `fastvuln_e2e` tag to point the feed at this
server and refuse non-loopback HTTP before dialing. The harness fails if
that guard fires, even when the command would only warn about the feed.
Child package managers fetch package fixtures, not Aikido. Only the CLI
fetches the feed. The harness also checks feed findings with check, scan
and the npm and pip wrappers.

Each manager then installs one package in a new project, through its
fastvuln integration:

| manager | integration |
| --- | --- |
| Bun | `@nsxbet/fastvuln-bun-scanner` in `bunfig.toml` |
| pnpm | `fastvuln hook install pnpm` (global pnpmfile) |
| Poetry | `fastvuln hook install poetry` (plugin) |
| npm, pip, uv | `fastvuln npm install`, `fastvuln pip install`, `fastvuln uv add` |

against a database in one of these states:

| case | database | stream | expected |
| --- | --- | --- | --- |
| clean, low, high, malware | fresh | up | installed, installed (warning), refused, refused |
| `FASTVULN_FATAL_SEVERITY=none` | fresh | up | a high vulnerability installs |
| sync failing | fresh | down | installed |
| synced at install | missing | up | installed: the install's sync fetches the database |
| sync failing | missing | down | refused |
| sync failing | stale | down | refused |
| `FASTVULN_ALLOW_STALE=1` | stale | down | installed; malware still refused |

A refusal passes only when the output gives the case's reason (the
advisory id, "no local database", "stale"), and an install only when the
package is on disk.

Each run gets its own `HOME`, caches and tool configuration under a
temporary directory; nothing in your own configuration is read or
changed. Two exceptions:

- Poetry runs only with `E2E_POETRY=1` (or `CI`): `fastvuln hook install
  poetry` adds the plugin to the Poetry on `PATH` (`poetry self add`), so
  point it at a throwaway Poetry. Installing the plugin needs PyPI (its
  build backend); the installs under test do not.
- pip comes from a `python3 -m venv`, which bundles it.

`E2E_REQUIRE=1` fails the run when a manager is missing from `PATH` (CI
sets it); `E2E_KEEP=1` keeps the work directory.
