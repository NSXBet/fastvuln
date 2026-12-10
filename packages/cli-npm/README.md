# fastvuln

The fastvuln CLI: offline vulnerability and malware checks against OSV.

```sh
bunx fastvuln sync
bunx fastvuln scan --strict .
bunx fastvuln hook install pnpm
```

`npx fastvuln ...` works the same way.

## How it is installed

This package is a small launcher. The real binary comes from a platform
package (`@nsxbet/fastvuln-<os>-<cpu>`) that your package manager installs as
an optional dependency. If you install with `--no-optional` or
`--omit=optional`, the binary is missing and the launcher says so.

## Hooks and the background service

When `hook install` or the background service runs from an npm package
directory, fastvuln copies the binary to your user config directory. That way
they keep working after the package cache is cleared. Run the install command
again after upgrading to refresh the copy.

## Wrappers

For the `fastvuln npm|pip|uv` wrappers, a native install (Homebrew or the
release archive) avoids the Node start-up on every command.

More: https://github.com/NSXBet/fastvuln
