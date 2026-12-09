# End-to-end run

Real package managers install from a local npm registry and a local PyPI
index while fastvuln checks every install against a database built and
published on the spot. Nothing under test comes from the internet.

```sh
mise run bootstrap             # prepare Go modules before fixture tests
mise run e2e                   # every manager on PATH
E2E_ONLY=npm,uv bun e2e/run.ts   # some of them
```

Fixture builds use the cached modules with the Go proxy, checksum
service and automatic toolchain downloads disabled.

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
fetches the feed. The harness also checks feed findings with check and
scan, and exercises v2 through the packed Bun scanner and client.

Each manager then installs one package in a new project, through its
fastvuln integration:

| manager | integration |
| --- | --- |
| Bun | `@nsxbet/fastvuln-bun-scanner` in `bunfig.toml` |
| pnpm | `fastvuln hook install pnpm` (global pnpmfile) |
| Poetry | the plugin rendered by `fastvuln hook print poetry` |
| npm, pip, uv | `fastvuln npm install`, `fastvuln pip install`, `fastvuln uv add` |

against a database in one of these states:

| case | database | stream | expected |
| --- | --- | --- | --- |
| clean, low, high, malware | fresh | up | installed, installed (warning), refused, refused |
| feed-only malware | both fresh | up | refused by every manager |
| `FASTVULN_SOURCES=osv` | OSV fresh, feed off | up | feed-only package installs without a feed request |
| feed down | OSV fresh, no local feed | up | warning, feed-only package installs, OSV malware refused |
| feed stale | OSV fresh, feed stale | up | warning, clean package installs, last-known feed malware refused |
| `FASTVULN_FATAL_SEVERITY=none` | fresh | up | a high vulnerability installs |
| sync failing | fresh | down | installed |
| synced at install | missing | up | installed: the install's sync fetches the database |
| sync failing | missing | down | refused |
| sync failing | stale | down | refused |
| `FASTVULN_ALLOW_STALE=1` | stale | down | installed; malware still refused |

A refusal passes only when the output gives the case's reason (the
advisory id, "no local database", "stale"), and an install only when the
package is on disk.

## The install proxy

npm, npx, pip, uv and uvx then run once more with `FASTVULN_PROXY=1`, the
local registry added to `FASTVULN_PROXY_HOSTS` with its ecosystem, and a cache of their own
per case:

| case | cache | expected |
| --- | --- | --- |
| a refused version, through a command that has no pre-install check (`npm exec`, `npx`, `pip download`, `uv run --with`, `uvx`) | cold | refused at the download: the registry never hands the file out |
| a clean package | cold | installs or runs, through the proxy |
| a refused version, installed | warm | refused by the pre-install check, without a download |
| a refused version, `npx` and `uvx` | warm | runs: the recorded gap, a cached package makes no request |
| `proxy` and `noproxy` in `.npmrc`, `proxy` in `pip.conf` | cold | the tool still goes through the install proxy, and the install proxy goes out through the proxy of the user |

A case passes on four things: the exit code, the reason in the output, what
must not be in the output, and whether the registry served the package
file. The registry is plain HTTP here, so these cases do not exercise the
certificates; `mise run e2e` ends with the Go test that does, against the
real clients (`TestClientsEnforceTheNameConstraints`): npm, Node, pip and
uv each have to refuse a certificate for a host outside the name
constraints of the proxy's authority.

## Isolation

Each run gets its own `HOME`, caches and tool configuration under a
temporary directory; nothing in your own configuration is read or
changed. When Poetry is on `PATH`, it builds the plugin with its installed
backend or the local wheel index and loads it from that temporary
directory, without using PyPI or changing the Poetry installation.
The harness rejects non-loopback requests from Python before dialing.
pip comes from a `python3 -m venv`, which bundles it.

To also smoke-test `fastvuln hook install poetry`, point
`E2E_POETRY_WHEELHOUSE` at a directory of prepared Poetry wheels for
the local Python version. This uses the real installer in a disposable
Poetry environment. The same loopback wheel index serves the installer
and its build dependencies. Include the conditional wheels below because
`poetry self add` resolves requirements for other platforms too.

```sh
# Prepare dependencies before the fixtures run.
python -m pip download --only-binary=:all: \
  --dest /tmp/fv-poetry-wheels poetry==2.5.3 \
  colorama==0.4.6 httpx2-jsfetch==0.1.0 pywin32-ctypes==0.2.3 \
  SecretStorage==3.5.0 jeepney==0.9.0 xattr==1.1.0
E2E_POETRY_WHEELHOUSE=/tmp/fv-poetry-wheels mise run e2e
```

`E2E_REQUIRE=1` requires every tool and the Poetry installer smoke.
`E2E_KEEP=1` keeps the work directory.
