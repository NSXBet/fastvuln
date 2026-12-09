# Diagrams

The interactive diagrams of the docs site. Each `<name>.<type>.json` is the
source; `<name>.html` is the page [Archify](https://github.com/tt-a1i/archify)
(Apache-2.0) renders from it, committed so the site builds without Archify or
the network. A page that links to `diagrams/<name>.html` on a line of its own
shows the diagram in place.

To change one, edit the JSON and render it again with Archify 3.2.0 (commit
`a4065941f12be7967436261d9934784e381d423c`), from the repository root:

```sh
node <archify>/bin/archify.mjs finalize <type> \
  apps/docs-web/diagrams/<name>.<type>.json apps/docs-web/diagrams/<name>.html \
  --quality showcase --out-dir <a scratch directory>
```

Delete the `*.delivery.json` receipt it leaves beside the page.
