# Diagrams

The interactive diagrams of the docs site. Each `<name>.<type>.json` here is
the source. [Archify](https://github.com/tt-a1i/archify) (Apache-2.0) renders
it to `content/public/diagrams/<name>.html`, which is committed so the site
builds without Archify or the network.

A page shows a diagram with the `Diagram` component:

```md
<Diagram name="install-check" title="What happens on an install" />
```

It frames the page in the site's theme, and "Open full page" shows the whole
Archify page over the current one (Escape closes it).

To change a diagram, edit the JSON and render it again with Archify 3.2.0
(commit `a4065941f12be7967436261d9934784e381d423c`), from the repository
root:

```sh
node <archify>/bin/archify.mjs finalize <type> \
  apps/docs-web/diagrams/<name>.<type>.json \
  apps/docs-web/content/public/diagrams/<name>.html \
  --quality showcase --out-dir <a scratch directory>
```

Delete the `*.delivery.json` receipt it leaves beside the page.
