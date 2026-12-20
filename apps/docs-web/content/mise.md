---
title: Use it with mise
description: Protect every project that lists bun, pnpm, npm, uv, Poetry or Composer in mise.toml, with no per-developer setup.
group: How-to guides
order: 5
icon: brand:mise
---

# Use it with mise

[mise](https://mise.jdx.dev) installs the tools a project needs and puts them on `PATH`. fastvuln can ride on that: list it in `mise.toml`, and every developer who runs `mise install` gets the [install checks](install-hooks.md) for that project.

Two parts make it work:

- **Shims.** `fastvuln shims install` makes a directory with `npm`, `npx`, `pip`, `pip3`, `uv` and `uvx`, plus `bun`, `pnpm`, `yarn` and `poetry`; those four run the real tool without a wrapper check, because their install check is the native hook. Each is a link to the fastvuln binary. Started under one of those names, fastvuln checks what is about to be installed, then runs the real tool. A directory on `PATH` covers a shell, a script, a `mise run` task and `mise exec`. An alias would cover only the shell.
- **Native hooks.** Bun, pnpm, Poetry and Composer have their own hooks. Those are set up once, not per command.

## Install fastvuln with mise

```toml
[tools]
"github:NSXBet/fastvuln" = "latest"   # from the GitHub release archives
# or, from the npm package:
# "npm:fastvuln" = "latest"
```

`github:OWNER/REPO` is the mise backend for tools published as GitHub release archives. The old `ubi:` backend is gone: mise removed it after 2026.11.14.

While the repository is private, the `github:` backend needs `GITHUB_TOKEN` (or `GH_TOKEN`) with read access to it. mise hides a release for its first 24 hours (`minimum_release_age`), so `latest` resolves to the previous release, or to nothing for a while after the first one. A pinned `github:` version installs on its first day. The `npm:` line is refused until the `fastvuln` package is 30 days old (mise's low-download package-age rule) unless the tool sets `allow_low_downloads = true`.

## A complete `mise.toml`

This protects a project that uses Bun, pnpm, npm (with node), uv and Poetry:

```toml
[tools]
"github:NSXBet/fastvuln" = "latest"
node = "24"
bun = "latest"
pnpm = "latest"
uv = "latest"
poetry = "latest"

[env]
# Ahead of the tools above, so `npm` is the shim and not mise's npm.
_.path = ["~/.local/share/fastvuln/shims"]

[hooks]
# Runs after `mise install`, with the tools on PATH. Safe to repeat.
postinstall = [
  "fastvuln shims install --dir ~/.local/share/fastvuln/shims",
  "fastvuln hook install pnpm",
  "fastvuln hook install poetry",
]
```

For a PHP project, add `"fastvuln hook install composer"` to the same list. It needs `composer` and `php` on `PATH`.

The shim directory is written out so the same file works on every machine. Without `--dir`, `fastvuln shims install` uses `fastvuln/shims` in your user config directory (`~/.config` on Linux, `~/Library/Application Support` on macOS). `fastvuln shims print` shows the directory and both snippets without changing anything.

Bun is the one piece mise cannot set up. Its scanner is a project setting: add the package (it is not on npm yet, see the [Bun scanner](bun.md) page), then point `bunfig.toml` at it, as the [Bun scanner](bun.md) page says:

```toml
# bunfig.toml
[install.security]
scanner = "@nsxbet/fastvuln-bun-scanner"
```

Sync the database once (`fastvuln sync`) and, if you like, keep it fresh in the [background](freshness.md#sync-in-the-background).

### What mise does with it

These were run against mise 2026.12.3, with a fake `node` in the shim directory and a real node 22 installed by mise:

| Started by | Which `node` runs |
|---|---|
| `mise exec -- node` | the shim: `_.path` comes first |
| a `mise run` task | the shim |
| a shell with `mise activate` (`mise env`, `mise hook-env`) | the shim |
| a shell where the project is not active | whatever is first on your own `PATH` |

In all three mise cases the `_.path` directory sits before the directory of every tool mise installs, and before mise's own `shims` directory. That order is why a shim named `uv` beats mise's `uv`. `~` works in `_.path`.

The `postinstall` hook runs when mise installs tools, even when everything is already installed, with the project as its working directory. So a new clone, a new tool version and a `fastvuln` upgrade all refresh the shims. `fastvuln hook install poetry` and `fastvuln hook install composer` replace the plugin each time, so a new binary path is picked up.

When the binary lives in a mise install directory, `fastvuln shims install` copies it to `fastvuln/bin` in your config directory and points the shims at the copy. Otherwise a `fastvuln` upgrade would remove the file the shims point at.

::: warning Gap
Verified: the PATH order, the hook environment, and a shim running the real npm under `mise exec` and `mise run`. Not run: `fastvuln hook install` for pnpm, Poetry and Composer from a mise hook with the mise-installed tools, which needs the downloads. They are the same commands as in [Install hooks](install-hooks.md), and a mise hook sees the installed tools on `PATH`.
:::

## Why not `[shell_alias]`

mise can define aliases:

```toml
[shell_alias]
npm = "fastvuln npm"
```

They exist only in an interactive Bash, Zsh or Fish shell where `mise activate` runs. Tasks, `mise exec` and scripts never see them. Checked: `mise hook-env` prints the alias for Bash and Zsh, and `mise env` and `mise exec` show nothing. mise's own documentation points to a wrapper script on `PATH` through `[env] _.path` for commands that must work everywhere. That is what the shims are.

## What is covered

| Covered | Not covered |
|---|---|
| `npm install`, `npm ci`, `npm update`, `npm exec`, `npx`, `npm init` and `npm create` with a registry initializer | Bare `npm init`, `npm audit fix` |
| `pip install` (also as `pip3`) | `pip download` |
| `uv sync`, `uv add`, `uv pip install`, `uvx`, `uv tool run` | `uv tool install` |
| Bun, with the scanner in `bunfig.toml` | Bun, in a project without it |
| pnpm, Poetry and Composer, once their hook is installed | `pnpm install --ignore-pnpmfile`, `composer install --no-plugins` |

Check the [protection contract](protection-contract.md) for exact command
boundaries and gaps. `FASTVULN_HOOK=0` skips the wrapper's pre-check for one
command. It does not disable an enabled download proxy or the configured
Bun scanner.

A shim can only wrap what it is named after. A tool that runs `npm` by its absolute path skips it.

## Check that it works

Inside the project:

```sh
which npm        # ~/.local/share/fastvuln/shims/npm
which -a npm     # the real npm comes after it
npm --version    # the real npm's version
fastvuln stats   # the install check shows up as a check event
```

The shims apply only where the project's environment is active: in a `mise activate` shell, under `mise exec` and in `mise run`. To cover every shell on the machine, put the directory on `PATH` in your profile instead:

```sh
export PATH="$HOME/.local/share/fastvuln/shims:$PATH"
```

## Remove it

```sh
fastvuln shims uninstall --dir ~/.local/share/fastvuln/shims
fastvuln hook uninstall pnpm
fastvuln hook uninstall poetry
fastvuln hook uninstall composer
```

`uninstall` removes only links that point to a fastvuln binary. `install` refuses to overwrite any other file in the directory.

::: warning Gap
Shims are not available on Windows yet, because symlinks need privileges there. `fastvuln shims` says so and exits. Use the [aliases](install-hooks.md#npm-uv-and-pip).
:::
