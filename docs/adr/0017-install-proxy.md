# ADR-0017: An opt-in local proxy checks what an install downloads

**Status:** Proposed

The download boundary below is unchanged by the package runner
pre-check. Covered npx, npm exec and initializer, uvx, and uv tool run
commands can now refuse cached versions even with the proxy off. This
ADR's original context describes the behavior before that pre-check.

## Context

The npm, pip and uv wrappers (ADR-0014 puts them in the CLI) check an install
before it runs: they read the lockfile, or ask the tool to resolve without
installing, and apply the install policy to the result. That leaves out what
a command downloads without saying so first:

- `npx`, `npm exec`, `uvx`, `uv run --with` and `pip download` install
  nothing the wrapper can resolve ahead of time, so they were not checked at
  all;
- a package fetched during the install that the resolution did not list;
- for Python, the resolution itself: `pip install --dry-run`, `uv lock` and
  `uv pip install --dry-run` download and build a source distribution to read
  its metadata, which runs its build code before fastvuln has an answer.

Every one of these is a request to a registry for a file whose name says
which package version it is. A proxy between the tool and the registry sees
that request before the tool gets a byte.

The constraints: nothing installed on the machine (no certificate in a trust
store, no daemon, no file that outlives the command), no change to the user's
configuration files, and a cost small enough to pay on every command.

## Decision

With `FASTVULN_PROXY=1`, a wrapper starts an HTTPS proxy on a loopback port
for the lifetime of its command and runs the tool, and the resolution step
before it, behind that proxy. It is off unless the variable is set. It is one
more check on top of the pre-install check, which still runs before the
install. `FASTVULN_HOOK=0` skips only the pre-install check. The proxy is not
a boundary: "What the proxy does not see" is part of the decision.

**What is intercepted.** `registry.npmjs.org`, `registry.yarnpkg.com`,
`pypi.org` and `files.pythonhosted.org`, plus the hosts in
`FASTVULN_PROXY_HOSTS`, a comma-separated list of `npm=host[:port]` or
`pypi=host[:port]` entries. For a `CONNECT` to one of them the proxy terminates
TLS and reads the requests; for plain HTTP it reads them directly. Any other
host is a tunnel: the proxy moves bytes and the tool verifies the real
certificate.

**What is judged.** A request whose path is a package file, read by a pure
function (`installproxy.Classify`): an npm tarball
(`[prefix/][@scope/]<name>/-/<name>-<version>.tgz`), a wheel, or a source
distribution. A source distribution's file name does not say where the name
ends, so every reading with a valid version is checked and one refusal
refuses the file. npm names keep their exact spelling and check the other
ASCII case variants in the index, since mirrors may fold names in either
direction. The ordinary pre-check and SDK lookup stay case-sensitive. The
decision is the wrappers' policy (`judge`) on the local database, opened once
per command: malware and a vulnerability at or above
`FASTVULN_FATAL_SEVERITY` refuse, and a missing or stale database refuses
every package file unless `FASTVULN_ALLOW_STALE` is set. Unknown verdicts
are also refused.

- A refused file is answered `403` and never requested from the registry. The
  wrapper prints the reasons once the tool has exited, since most tools do
  not print the body of a `403`, and the command exits non-zero. An error or
  unknown answer exits `2`.
- A path that is not a package file name is forwarded without a decision.
  This is deliberate: a registry has many such paths (package metadata, index
  pages, search, audit, publish) and they have to keep working. There is no
  strict mode that refuses them.
- A package file whose name or version cannot be read, or a path a server
  could resolve differently than the parser (dot segments, a backslash, an
  escape that survives one decoding), is refused.
- The request goes where the tunnel was opened to, never where its `Host`
  header says. Headers are forwarded untouched, bodies are streamed, and the
  registry's certificate is verified against the wrapped tool's effective
  roots. An error on the way to the registry fails the request.

**The certificate authority.** One per command, ECDSA P-256, in two levels:

- a root, which is what the tools are told to trust. Its key signs one
  certificate and is dropped before the proxy starts;
- an intermediate, signed by the root, with critical X.509 name constraints
  that permit the intercepted hosts and exclude every other name and address,
  and a path length of zero. Its key stays in the wrapper's memory and signs
  the leaves.

The constraints are on the intermediate because RFC 5280 requires a client to
process the constraints of the certificates below its trust anchor, and does
not require it for the anchor. A permitted DNS name also permits its
subdomains, so the proxy itself refuses to sign for anything but a listed
host, exactly. No private key is written anywhere. The root certificate and
the bundles below go to a 0700 directory that is removed when the command
exits.

**Who may use the proxy.** Loopback is reachable by every process of the
machine, and the proxy can reach any host, through the user's own proxy and
with its credentials when there is one. So the proxy makes a 128-bit secret
per command and puts it in the proxy URL
(`http://fastvuln:<secret>@127.0.0.1:<port>`). A request or a `CONNECT`
without the matching `Proxy-Authorization` gets `407`; the comparison is
constant-time; the secret is never logged. The proxy serves 512 connections
at once, holds 128 tunnels to hosts it does not intercept, and drops a
connection that sends no request for 30 seconds.

**The environment of the command.** Only the child's environment changes; the
wrapper's own (and so its database sync) does not. The variables reach every
descendant of the command, so each is changed as little as it takes:

- the proxy variables in both cases, and the ones npm and pip read as
  their own setting before the environment (`npm_config_proxy`,
  `npm_config_https_proxy`, `PIP_PROXY`). Yarn uses
  `YARN_HTTP_PROXY` and `YARN_HTTPS_PROXY` without changing generic
  settings for descendants;
- `NO_PROXY`, `no_proxy` and npm's `noproxy` lose entries that overlap an
  intercepted host and port. The two environment lists remain distinct.
  An exception for a different port stays. npm skips an empty
  configuration variable, so an empty list is written as a name that matches
  no host;
- `NODE_EXTRA_CA_CERTS` gets what it named plus the root;
- `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE` and `PIP_CERT` each
  get what that variable named before plus the root: the user's file, else
  the file of the variable its tool falls back to, else the system roots
  or Requests' default bundle for Poetry. Runtime-specific system
  store settings that affect Node or Bun are not replaced.
  `npm_config_cafile` is set only when the user had a cafile;
- `NODE_USE_ENV_PROXY=1`, without which `fetch` in Node ignores the proxy.

The proxy the user had stays the way out. For npm and npx, the proxy asks
the selected npm installation for its effective configuration. npm resolves
the builtin, global, user, project and environment layers. An unreadable
answer or a protected proxy setting stops startup without exposing the
value. For pip, the proxy reads `proxy` and `cert` in `pip.conf`. It applies
the wrapped tool's bypass rules. npm compares hostname suffixes and does
not recognize a port qualifier. uv compares IPs, networks or DNS names.
pip only matches a port qualifier on a hostname with an explicit port.

**Upstream waits.** The proxy gives the upstream 30 seconds to send response
headers after the request is written. The handshake to open a blind tunnel
has a 30-second bound as well, including any upstream `CONNECT` exchange.
Cancellation closes a pending exchange. Uploads, response bodies, blind
tunnels and upgraded connections can keep streaming while making progress.
After 30 seconds idle the proxy closes the stream. An idle timeout is a
no-answer verdict only for a pending artifact transfer.

**Closing.** When the tool exits the wrapper closes the proxy, which stops
accepting, cancels and waits for the decisions in flight (5 seconds at most),
then closes the connections. Only then are the refusals read and the database
closed. The database also takes a lock around each answer, so it cannot be
closed under one. With the proxy enabled, interrupting preflight cancels
resolution, restores files it rewrote, and removes the temporary trust
directory before the wrapper exits.

**New commands.** `fastvuln npx` and `fastvuln uvx`, and a shim for each.
Without `FASTVULN_PROXY=1` they replace themselves with the real tool.

**Phase 2.** The proxy also wraps pnpm, Yarn 4, Bun and Poetry. These
shims hand off before reading policy or recording a check when the
proxy is off. The existing pnpm and Poetry hooks and Bun scanner
remain independent. The new shims skip foreign entries with a warning.
The pnpm configuration probe is offline and disables pnpmfiles, config
dependencies and package-manager bootstrap. Yarn uses only its own
proxy settings and leaves the generic variables intact for Git.
For Node and Bun, the runtime supplies default TLS roots, including
explicit additions. Poetry uses Requests' own default bundle unless a
replacement is configured. If the runtime or trust settings cannot be
identified, the wrapper stops. Bun refuses automatic dotenv loading
behind the proxy. Yarn Classic is not supported.

## What the proxy does not see

Each line has a test that shows it (`TestNotSeen…` in
`apps/cli/internal/installproxy`, `TestWrapBehindProxyDoesNotSee…` in the
CLI, and the warm-cache cases of `mise run e2e`).

- **A cache hit.** A version the tool already has is not requested. The
  pre-check still refuses it for the commands it covers, including
  `npx` and `uvx` when the pre-check is enabled.
- **A host that is not on the list.** A private registry or mirror that is
  not in `FASTVULN_PROXY_HOSTS`, the intercepted registry by its IP address
  or another name, a Git remote, a tarball URL on another site. Registries
  named in the tools' configuration are not discovered yet.
- **A path that is not a package file name** on an intercepted host. It is
  forwarded as metadata, so a registry that serves package files under such
  paths is not judged.
- **The bytes.** The decision is on the name and version in the URL. A
  registry that serves other content under a clean name is believed.
- **Redirects out of coverage.** A judged request can redirect only to a
  recognized package path on a listed host. An unjudged request redirected to an
  unlisted host is downloaded through a tunnel. The proxy records it and
  the wrapper prints `fastvuln: not checked: …`.
- **A program that does not use the proxy.** One that never reads the proxy
  variables, a script that unsets `HTTPS_PROXY` or sets `NO_PROXY` again, a
  command line with `--proxy` or `--noproxy`, a Node too old for
  `NODE_USE_ENV_PROXY`.
- **A tool started without the wrapper**: `python -m pip`, direct `corepack`,
  or a full path.

## Measurements

Linux x86-64, npm 11.21, Node 26.14, pip 26.2, uv 0.13.12, Go 1.25.

| What | Result |
|---|---|
| `fastvuln uv --version`, mean of 50 | 6 ms without the proxy, 14 ms with it |
| cold `npm install express typescript webpack` (151 packages), 3 runs each | 2.1 to 2.2 s without, 2.1 to 2.3 s with; the same lockfile |
| a certificate for a host outside the constraints, signed by the same intermediate | refused by npm ("permitted subtree violation"), Node `fetch`, pip (OpenSSL, the same error) and uv (rustls, `NameConstraintViolation`); each first accepted a host inside them |
| the secret | sent with `CONNECT` by npm, Node, pip and uv, and by curl, git and Python's urllib started from a script; sent on plain-HTTP requests by npm, npx, pip, uv and uvx |
| refused at the download, public registries | `npx json5@1.0.1`, `uvx --from pyyaml==5.3` (a source distribution, before its build), `pip download pyyaml==5.3` |
| end to end, local registry | `mise run e2e`: 19 proxy cases across npm, npx, pip, uv and uvx, in 85 cases overall |

The first run of the cold install without the proxy took 5.3 s; it is left out
as the run that warmed the network path.

## Alternatives considered

- **Extend the list of wrapped commands.** `npx` and `uvx` resolve and run in
  one step, with no dry run to ask first. A check written per command also
  cannot see a download the command does not announce.
- **A registry mirror on localhost** (`--registry`, `--index-url`). The tools
  write the registry URL into lockfiles, and a user's private registry
  settings would have to be translated per tool. A proxy leaves every URL as
  it is.
- **A certificate authority installed once on the machine.** Faster by a few
  milliseconds, and a standing key that can sign for any host: the opposite
  of what a security tool should leave behind.
- **Name constraints on a single self-signed certificate.** Simpler, and the
  first implementation. RFC 5280 does not make a client process the
  constraints of its trust anchor, so the protection rested on behaviour the
  clients do not promise.
- **A proxy without a secret.** Any local process could have used it as a
  relay, with the credentials of the user's own proxy.
- **Refusing every path the parser does not recognise** on an intercepted
  host. It breaks metadata, search, audit and publish, which are most of what
  a registry serves.

## Consequences

- Commands without a pre-check are judged at the download when the proxy
  is on and the cache is cold. This remains true of package runners when
  their pre-check is explicitly disabled.
- With the proxy on, every command of a wrapped tool runs as a child of the
  wrapper instead of replacing it, since the proxy has to outlive the tool.
  Signals are passed on. The local log stores the wrapper exit, the child
  exit when known, and the proxy verdict separately.
- pip and uv still fall back to the system bundle. For Node, Bun and
  Poetry, the proxy uses an explicit replacement or the observed
  runtime defaults. Poetry gets the same bundle plus the proxy root
  for its own Requests client.
- The proxy refuses unusable replacements and trust settings it cannot
  reproduce, including inline npm CAs. Windows is not supported yet.
- A proxy set on the command line is not read. SOCKS proxies are refused
  with a message.
- A process the command leaves running keeps proxy variables that point at a
  closed port.
- A local writer replacing Yarn configuration in the checkout between
  validation and the probe is outside the proxy's threat model.

Open: finding private registries in the tools' configuration, shims for
pnpm, Yarn, Bun and Poetry behind the proxy, a check on the bytes (the
registry's own integrity hashes), and whether it should ever be on by
default. That last one needs the gaps above to be smaller first.

### Phase 2 coverage

The loopback E2E runs the proxy alone and the native check alone with
the same synthetic blocked version. Both checks can cover one case.
An input refusal is not a version check. For the default pip and uv
wrappers, extra trials verify that explicit wheel URLs and Git inputs
stop before any fixture request, both with the pre-check alone and
with the proxy and pre-check on. Only the separate proxy and native
trials populate the table.
The redirect stays on the declared host. The IP is not declared in
the proxy host list. The NO_PROXY case starts with the declared host
in the bypass list. Yarn ignores NO_PROXY for its HTTP client. Git
uses a local repository.

<!-- proxy-coverage:start -->

| Manager | Case | Checked by proxy | Checked by pre-check or hook | Not checked |
| --- | --- | --- | --- | --- |
| npm | Warm cache | — | Yes | — |
| npm | Redirect | Yes | Yes | — |
| npm | Private registry declared | Yes | Yes | — |
| npm | Private registry not declared | — | Yes | — |
| npm | Direct tarball / wheel URL | Yes | Yes | — |
| npm | Registry by IP | — | Yes | — |
| npm | Git dependency | — | Yes | — |
| npm | Lockfile install | Yes | Yes | — |
| npm | NO_PROXY bypass | Yes | Yes | — |
| npx | Warm cache | — | Yes | — |
| npx | Redirect | Yes | Yes | — |
| npx | Private registry declared | Yes | Yes | — |
| npx | Private registry not declared | — | Yes | — |
| npx | Direct tarball / wheel URL | Yes | Input refused | — |
| npx | Registry by IP | — | Yes | — |
| npx | Git dependency | — | Input refused | Yes |
| npx | Lockfile install | — | — | No lockfile install command |
| npx | NO_PROXY bypass | Yes | Yes | — |
| pip | Warm cache | — | Yes | — |
| pip | Redirect | Yes | Yes | — |
| pip | Private registry declared | Yes | Yes | — |
| pip | Private registry not declared | — | Yes | — |
| pip | Direct tarball / wheel URL | Yes | Input refused | — |
| pip | Registry by IP | — | Yes | — |
| pip | Git dependency | — | Input refused | Yes |
| pip | Lockfile install | Yes | Yes | — |
| pip | NO_PROXY bypass | Yes | Yes | — |
| uv | Warm cache | — | Yes | — |
| uv | Redirect | Yes | Yes | — |
| uv | Private registry declared | Yes | Yes | — |
| uv | Private registry not declared | — | Yes | — |
| uv | Direct tarball / wheel URL | Yes | Input refused | — |
| uv | Registry by IP | — | Yes | — |
| uv | Git dependency | — | Input refused | Yes |
| uv | Lockfile install | Yes | Yes | — |
| uv | NO_PROXY bypass | Yes | Yes | — |
| uvx | Warm cache | — | Yes | — |
| uvx | Redirect | Yes | Yes | — |
| uvx | Private registry declared | Yes | Yes | — |
| uvx | Private registry not declared | — | Yes | — |
| uvx | Direct tarball / wheel URL | Yes | Input refused | — |
| uvx | Registry by IP | — | Yes | — |
| uvx | Git dependency | — | Input refused | Yes |
| uvx | Lockfile install | — | — | No lockfile install command |
| uvx | NO_PROXY bypass | Yes | Yes | — |
| pnpm | Warm cache | — | Yes | — |
| pnpm | Redirect | Yes | Yes | — |
| pnpm | Private registry declared | Yes | Yes | — |
| pnpm | Private registry not declared | — | Yes | — |
| pnpm | Direct tarball / wheel URL | Yes | — | — |
| pnpm | Registry by IP | — | Yes | — |
| pnpm | Git dependency | — | — | Yes |
| pnpm | Lockfile install | Yes | Yes | — |
| pnpm | NO_PROXY bypass | Yes | Yes | — |
| yarn | Warm cache | — | — | Yes |
| yarn | Redirect | Yes | — | — |
| yarn | Private registry declared | Yes | — | — |
| yarn | Private registry not declared | — | — | Yes |
| yarn | Direct tarball / wheel URL | Yes | — | — |
| yarn | Registry by IP | — | — | Yes |
| yarn | Git dependency | — | — | Yes |
| yarn | Lockfile install | Yes | — | — |
| yarn | NO_PROXY bypass | — | — | Not applicable (Yarn ignores NO_PROXY) |
| bun | Warm cache | — | Yes | — |
| bun | Redirect | Yes | Yes | — |
| bun | Private registry declared | Yes | Yes | — |
| bun | Private registry not declared | — | Yes | — |
| bun | Direct tarball / wheel URL | Yes | — | — |
| bun | Registry by IP | — | Yes | — |
| bun | Git dependency | — | — | Yes |
| bun | Lockfile install | Yes | Yes | — |
| bun | NO_PROXY bypass | Yes | Yes | — |
| poetry | Warm cache | — | Yes | — |
| poetry | Redirect | Yes | Yes | — |
| poetry | Private registry declared | Yes | Yes | — |
| poetry | Private registry not declared | — | Yes | — |
| poetry | Direct tarball / wheel URL | Yes | — | — |
| poetry | Registry by IP | — | Yes | — |
| poetry | Git dependency | — | — | Yes |
| poetry | Lockfile install | Yes | Yes | — |
| poetry | NO_PROXY bypass | Yes | Yes | — |

<!-- proxy-coverage:end -->
