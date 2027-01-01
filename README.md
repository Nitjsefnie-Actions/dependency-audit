# dependency-audit

Install pip-audit from a pinned manifest and audit every requirements
manifest, retrying only transport and service failures.

pip-audit resolves each requirements file to its full transitive tree and
checks every resolved version against the PyPI advisory database or OSV. A
vulnerability fails the build, and on the default branch each one also gets an
issue of its own; see [The report and the issues](#the-report-and-the-issues).

The same action and job can also audit the workspace's npm or pnpm lockfile
and its Cargo lockfiles; see
[The npm and pnpm audits](#the-npm-and-pnpm-audits) and
[The Cargo audit](#the-cargo-audit).

## Usage

Drop this workflow into `.github/workflows/audit.yml`. Every input is listed
at its default, so a consumer edits values only:

```yaml
name: audit
on:
  push:
    branches: [main, master]
  pull_request:
  schedule:
    - cron: '12 4 * * *'
  workflow_dispatch:
  workflow_call:
permissions:
  contents: read
concurrency:
  group: ${{ github.workflow == 'audit' && format('audit-{0}', github.event_name == 'push' && github.sha || github.ref) || format('audit-called-{0}', github.run_id) }}
  cancel-in-progress: true
jobs:
  pip-audit:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    permissions:
      contents: read
      issues: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
      - name: Audit dependencies
        uses: Nitjsefnie-Actions/dependency-audit@fc053f99278a4af024ef2af3a55bd8e77ea06865 # v1.2.1
        with:
          manifests: 'requirements*.txt'
          pip-audit-requirements: 'requirements-pip-audit.txt'
          python-version: '3.15'
          only-binary: 'false'
          require-hashes: 'false'
          install-retry: 'whole-command'
          audit-options: ''
          retry-on: 'transport-and-service'
          audit-retry: 'three-attempts'
          project: 'false'
          pyproject-extras: 'false'
          local-version-manifest: ''
          sdist-wheels: ''
          sdist-wheels-for: ''
          ignore-vulns: ''
          ecosystems: 'python'
          node-version: '24.24.0'
          pnpm-version: '12.23.0'
          file-issues: 'true'
```

The repository also needs the manifest `pip-audit-requirements` names, which
pins the pip-audit to install; at the default it is `requirements-pip-audit.txt`:

```
# Dependabot's pip ecosystem keeps this current.
pip-audit==2.10.1
```

The action takes no secret. It uses the job's `github.token` to read the base
branch on a pull request or merge group (see
[Package sources a pull request adds](#package-sources-a-pull-request-adds))
and to file issues on the default branch.
It does not check the repository out: the checkout step runs first, with
`persist-credentials: false` because nothing in the job pushes. Its steps run
under `bash` in `$GITHUB_WORKSPACE`.

- **The cron is what keeps the gate answering.** Every other gate answers
  "did this commit break something", so push and pull request events suit
  it. This one answers "is a version pinned months ago still safe", and that
  answer changes when someone publishes an advisory against an unchanged pin,
  with no commit to hang a run on. An event-only audit reports clean forever
  on exactly that commit. The daily cron, at 04:12 UTC off the hour, is what
  makes this a gate rather than an event check. Daily rather than weekly: an
  advisory is actionable the day it lands, and a run costs about a minute.
- **Push names the default branch; pull request is unfiltered.** Every pull
  request runs the audit, so a required `pip-audit` check exists on one that
  touches no manifest, and a pull request's branch is not audited twice.
  `workflow_call` lets another workflow call this one as a job; a gate that
  calls it on both events takes the place of both triggers here. The calling job must then grant
  `issues: write` too, because GitHub refuses to start a called job that asks
  for more than its caller has.
- **Concurrency.** A standalone run gets `audit-<sha>` on a push, so a newer
  push cannot cancel a landed commit's verdict, and `audit-<ref>` otherwise,
  so a superseded pull request head is cancelled. A called workflow sees its
  caller's `github` context, `github.workflow` included, so a called run gets
  a group of its own, `audit-called-<run id>`, and its cancellation is left
  to the caller's group.
- **`timeout-minutes: 15`.** A package index that stops answering
  mid-request fails the job in minutes instead of holding a runner for
  GitHub's six-hour default.

## Inputs

The example column names the consumers that set a non-default value.

| Input | Default | Effect | Non-default example |
|---|---|---|---|
| `manifests` | `'requirements*.txt'` | Bash glob patterns, relative to the workspace and separated by spaces or newlines, naming the manifests to audit. A pattern with no glob character (`*`, `?`, `[`) names one file, and the step fails before any pip-audit call when it is missing. | `'requirements*.txt .github/workflows/requirements*.txt'` (comment-ratchet, test-ratchet, pin-guard); `'.github/workflows/requirements*.txt'` (size-ratchet, claim, nitjsefni.eu); `'requirements/*.txt'` (gh-widgets); `'backend/requirements.txt requirements*.txt'` (claudit); `'requirements-dev.txt requirements-release.txt requirements-pip-audit.txt'` (daedalus); `'.github/workflows/requirements-*.txt requirements-*.txt'` (discord-mailbox); `'requirements-dev.txt requirements-test.txt'` (session-parsers, usage-query); the six files by name (docs-hub) |
| `pip-audit-requirements` | `'requirements-pip-audit.txt'` | Path, relative to the workspace, of the pinned manifest pip-audit itself is installed from. The step fails before any install when it is missing. | `'.github/workflows/requirements-pip-audit.txt'` (comment-ratchet, test-ratchet, pin-guard, size-ratchet, claim, nitjsefni.eu); `'requirements/pip-audit.txt'` (gh-widgets); `'requirements-dev.txt'` (discord-mailbox); `'requirements-audit.txt'` (git-coauthorship, docs-hub) |
| `python-version` | `'3.15'` | The Python that `actions/setup-python` sets up, on which pip-audit and the Cargo audit's own script run. | `'3.13'` (discord-mailbox, git-coauthorship, session-parsers, session-archivers, usage-query) |
| `only-binary` | `'false'` | `'true'` passes `--only-binary=:all:` to the install, so no source build runs. | `'true'` (secret-scan, commit-scopes, freshness, comment-ratchet, test-ratchet, pin-guard, size-ratchet, claim, nitjsefni.eu, gh-widgets) |
| `require-hashes` | `'false'` | `'true'` passes `--require-hashes` to the install. | `'true'` (discord-mailbox, git-coauthorship, docs-hub) |
| `install-retry` | `'whole-command'` | How the install is retried; see [The install](#the-install). | `'pip'` (secret-scan, commit-scopes, freshness, pr-gate, gh-widgets); `'none'` (daedalus, discord-mailbox, git-coauthorship, session-parsers, session-archivers, usage-query, docs-hub) |
| `audit-options` | `''` | Further pip-audit options, separated by whitespace, passed to every pip-audit invocation. | `'--disable-pip'` (discord-mailbox); `'--disable-pip --require-hashes'` (git-coauthorship) |
| `retry-on` | `'transport-and-service'` | Which failures an attempt retries; see [Retries](#retries). | `'transport'` (discord-mailbox, git-coauthorship, session-parsers, session-archivers, usage-query); `'index'` (daedalus) |
| `audit-retry` | `'three-attempts'` | How often an attempt is retried; see [Retries](#retries). | `'window'` (ai-researcher) |
| `project` | `'false'` | `'true'` also audits the project at the workspace root, `pip-audit .`, before everything else. | `'true'` (session-archivers) |
| `pyproject-extras` | `'false'` | `'true'` also audits every requirement of every `[project.optional-dependencies]` extra of `pyproject.toml`. | `'true'` (daedalus) |
| `local-version-manifest` | `''` | A hash-pinned manifest audited on OSV together with the public release of its one local-version wheel pin. | `'requirements-test.txt'` (daedalus) |
| `sdist-wheels` | `''` | A hash-pinned manifest whose packages are built into wheels from their sdists before any audit. | `'requirements-pyyaml.txt'` (claudit) |
| `sdist-wheels-for` | `''` | Patterns, as in `manifests`, naming the manifests whose audit takes the `sdist-wheels` packages only from those wheels. | `'backend/requirements.txt requirements-test.txt'` (claudit) |
| `ignore-vulns` | `''` | Advisory ids to ignore, separated by spaces or newlines. Text from `#` to the end of a line is a comment. Each id becomes `--ignore-vuln <id>` on every pip-audit invocation, and the Cargo audit leaves out each advisory whose id or alias is listed. | none in use |
| `ecosystems` | `'python'` | The audits to run, separated by spaces or newlines, each at most once: `python` (pip-audit, as [The install](#the-install), [What is audited](#what-is-audited) and [Retries](#retries) describe), `cargo` (every tracked `Cargo.lock`; see [The Cargo audit](#the-cargo-audit)), `npm` (the workspace's `package-lock.json`) and `pnpm` (the workspace's `pnpm-lock.yaml`), never both `npm` and `pnpm`. | `'python npm'` (docs-hub) |
| `node-version` | `'24.24.0'` | The Node that `actions/setup-node` sets up when `npm` or `pnpm` is listed; npm runs as the release that Node bundles. `pnpm` needs a Node that ships corepack, 24 or earlier: Node 25.0.0 stopped distributing it. | none in use |
| `pnpm-version` | `'12.23.0'` | The pnpm release corepack installs when `pnpm` is listed. A `package.json` whose `packageManager` names another release needs this set to match: under corepack pnpm never switches releases, so it refuses to run unless the workspace sets `pmOnFail` (or `devEngines.packageManager.onFail`) to `warn` or `ignore`, which lets the pinned release run anyway. | none in use |
| `file-issues` | `'true'` | `'true'` files an issue for each vulnerability a run on the default branch finds; see [The report and the issues](#the-report-and-the-issues). | none in use |

`only-binary`, `require-hashes`, `project`, `pyproject-extras` and
`file-issues` take only `'true'` or `'false'`, and `install-retry`, `retry-on` and `audit-retry` only
their listed values. Any other value fails the action before Python is set
up, naming the input and the values it accepts. These inputs, and every other
one above `ecosystems`, are read only when `ecosystems` lists `python`, but
for `python-version` and `ignore-vulns`, which `cargo` reads too.

An `ecosystems` value that is empty, names anything else, repeats a value or
lists both `npm` and `pnpm` fails the action the same way, before any setup
step: `input ecosystems must be one of: python cargo npm pnpm (got '<value>')`.

## The install

pip-audit is installed with
`python -I -m pip install [--require-hashes] [--only-binary=:all:] -r <pip-audit-requirements>`,
from a manifest in the consumer's repository rather than an inline pin:
Dependabot's pip ecosystem reads manifest files, never a `run:` block, so an
inline pin could only go stale unnoticed.

The action never runs `pip install --upgrade pip`. An unreviewed pip upgrade
is an unaudited component, the very thing this gate judges; the stock pip of
the Python that setup-python installs reads the pinned manifest. The action
keeps no pip cache, which would change only the speed.

`install-retry` picks one of three forms:

- `whole-command`: after a nonzero exit, print `exit <status>, retrying in <n>s`
  on stderr and rerun the whole command after 1, 2, 4 ... seconds, doubling
  each time. Give up with pip's own exit status once the next pause would
  bring the command's elapsed time past 300 seconds.
- `pip`: add pip's own `--retries 8 --timeout 60` and install once. pip
  retries connection errors, HTTP 500, 502, 503, 520 and 527 responses, and a
  429 that carries `Retry-After` (`status_forcelist` in pip's
  `network/session.py` and its vendored urllib3 `Retry`); a 504 is not
  retried.
- `none`: install once.

The `sdist-wheels` build,
`python -I -m pip wheel --require-hashes --only-binary=:all: --no-binary=<names> -r <sdist-wheels> -w <dir>`,
takes the same form. `<names>` are the packages the manifest pins, and
`<dir>` is a directory under `$RUNNER_TEMP`.

pip-audit runs in the workspace, so a path requirement in a manifest resolves
against it, and each `python -m pip` it starts runs there too. The step sets
`PYTHONSAFEPATH=1` and points `PYTHONPATH` at a `sitecustomize.py` under
`$RUNNER_TEMP` that takes the workspace off the front of `sys.path` before
such a module runs, so no module committed to the workspace stands in for pip
or for a module pip imports, on a Python before 3.11 too, which ignores
`PYTHONSAFEPATH`. A `PYTHONPATH` the job sets does not reach pip-audit.

## What is audited

In this order, each by its own pip-audit invocation, after any audit against
the base branch's sources that
[Package sources a pull request adds](#package-sources-a-pull-request-adds)
describes:

1. With `project: 'true'`, the project:
   `pip-audit --progress-spinner off <audit-options> .`.
2. With `pyproject-extras: 'true'`, a file under `$RUNNER_TEMP` holding every
   requirement of every extra, one per line, printed before its audit. Every
   extra is read, not only the ones a repository has today. When
   `pyproject.toml` declares none, the step fails: pip-audit would accept the
   empty file and report every other surface clean, so the gate would cover
   less than it claims without saying so.
3. Each manifest the `manifests` patterns match:
   `pip-audit --progress-spinner off <audit-options> --requirement <manifest>`.
   A manifest an `sdist-wheels-for` pattern matches is audited with
   `PIP_FIND_LINKS` naming the wheel directory and `PIP_ONLY_BINARY` naming
   the built packages, so its resolution takes those packages only from the
   wheels.
4. With `local-version-manifest` set, the named hash-pinned file, then the
   public release of its one wheel pin with a local version. A pin such as
   `pytest @ https://.../pytest-<X>%2Bosc1-...whl` carries a version PyPI's
   feed does not know and skips, so the file is audited with
   `--vulnerability-service osv`. OSV orders `X+osc1` above `X`, so the pin
   matches a range fixed above `X` but not one that ends at `X` itself; the
   derived `pytest==<X>` is audited too, with
   `--vulnerability-service osv --no-deps --disable-pip`. The second runs only
   when the first passes, and the pair is retried as one attempt. The step
   fails when the file does not pin exactly one such wheel, and when a clean
   pair's output contains `Skip Reason`, since a skipped requirement was not
   audited.

Each id from `ignore-vulns` follows as `--ignore-vuln <id>` on every
invocation, in the order given.

The patterns are expanded when the step runs, in the order given, each
pattern's matches in bash's sorted glob order. A manifest added later that a
pattern matches joins the audit without a workflow edit. When the patterns
match no file, the step fails, naming them, with `nothing to audit`.
pip-audit's own manifest is audited only when a pattern matches it, which the
default pair does: a consumer whose pip-audit manifest sits outside its
`manifests` patterns adds a pattern for it.

**Each manifest is audited alone.** pip-audit resolves all `--requirement`
files of one invocation in one internal pip run, and a hash-pinned manifest
beside unhashed ones switches that run to hash mode, which fails on the
hashes the others do not carry. Each manifest is consumed by its own install,
so each is audited the way that install consumes it.

**Requirements for another platform.** pip-audit resolves for the runner alone,
so it says nothing about a requirement whose marker is false there, such as
`colorama==0.4.6 ; sys_platform == 'win32'` on Linux. Right after each audit of
the list above, those requirements of the same file, and of the files it
includes through `-r`, are audited by a call of their own:
`pip-audit --progress-spinner off <audit-options> --no-deps --disable-pip --requirement <file>`,
where `<file>` is under `$RUNNER_TEMP` and holds their pins without markers or
hashes, and is printed before its audit. `--require-hashes` is left out of
`<audit-options>`, and those of `local-version-manifest` are looked up on OSV.
Nothing is resolved, because a package for another platform may have no file
that installs on the runner, so a dependency such a package brings in is
audited only when the file pins it too, as a compiled lockfile does. A name
pinned to several versions takes one call for each. A wheel URL counts as a pin
of the version in its file name. A requirement with no `==` pin has no version
to look up and prints as
`NOT audited: <file>: '<requirement>': its marker is false on this runner, and it has no == pin to look up`,
which does not fail the step.

## Package sources a pull request adds

A requirements file can name where pip finds a package as well as which one. A
pull request that adds `--index-url`, `--extra-index-url` or `--find-links`, or
replaces a pin with a path to a wheel, could have pip resolve a copy of a
package whose dependencies were stripped, and the audit would then report clean
for dependencies it never resolved. So on every event whose payload carries a
`pull_request` object (`pull_request`, `pull_request_target`,
`pull_request_review` and `pull_request_review_comment`, compared with
`pull_request.base.ref`) or a `merge_group` object (compared with
`merge_group.base_ref`), every requirement behind such a new line is also
audited against the sources the base branch names.

**Which files.** The files the install step reads: each file the `manifests`
patterns match, `pip-audit-requirements`, `local-version-manifest` and
`sdist-wheels` when set, and every local file they include through `-r` or `-c`
(resolved against the including file's directory, as pip does; a file reached
through both is read both ways), each read the
way pip builds a requirements file's logical lines: `\` continuations joined,
`#` comments dropped, a UTF-8 or UTF-16/32 byte-order mark or a PEP 263
`coding:` line honoured. With `project: 'true'` the `name @ url` entries of
`pyproject.toml`'s `[project].dependencies` count too, and with
`pyproject-extras: 'true'` those of every optional-dependencies list.

**Which lines.** A line is a package source line unless it is a plain name
requirement (a name, extras, version specifiers and a marker, with only
`--hash` or `--config-settings` after it) or a line of options that never
choose where a package comes from (`--no-binary`, `--only-binary`,
`--prefer-binary`, `--require-hashes`, `--no-require-hashes`, `--pre`,
`--all-releases`, `--only-final`, `--use-feature`, `--hash`,
`--config-settings`). So `-i`/`--index-url`, `--extra-index-url`, `--no-index`,
`-f`/`--find-links`, `--trusted-host`, `-e`, a path, URL, VCS or
`name @ url` requirement, an archive file name, an `-r`/`-c` include, a line
holding `$` (pip substitutes `${NAME}` from the environment) and every line pip
would not parse all count. Options are resolved as pip resolves them, a unique
abbreviation (`--extra-index`) included.

**The comparison.** The step "Compare the manifests' package sources with the
base branch" reads the base branch's current tip, not the `base.sha` the event
recorded, as one archive of the whole tree, from
`$GITHUB_API_URL/repos/<base repository>/tarball/<base branch>` with the job's
`github.token`, so a pull request whose manifests carry a source line needs
`contents: read`, which the Usage example grants. A symlink in that tree is
followed as git checks it out, while it stays inside the tree; one that leaves
it, dangles or loops reads as absent. The step is the only one that holds the
token on a pull request; it installs and builds nothing, and it runs Python with `-I`, so no
module in the workspace is imported. A line is new when the same path on the
base branch holds no line equal to it, whitespace runs collapsed. A read that fails with no HTTP status, a 429 or a 5xx is retried
after 15 and then 30 seconds, printing
`manifest sources: attempt <n> of 3: the base branch's tree could not be read (<reason>); retrying`.
When the base still cannot be read, the endpoint answers any other status, or
`GITHUB_API_URL` or the token is empty, the step prints
`manifest sources: the base branch's tree could not be read (<reason>), so every package source line counts as new`
and goes on: an unreadable base never fails the step by itself.

**Which requirements are behind a new line.** In each file the install step
reads, a new option line, include or unparsed line puts every requirement of
that file and the files it includes through `-r` behind it; a constraint file's
requirement only when it is new itself. Otherwise only the new path or URL
requirements are. Each becomes a name requirement: a plain one as written,
without its options, and a wheel path or URL as `<name>==<version>` from the
wheel's file name, its build tag and any `+local` label cut, keeping the extras
of a `<name>[<extras>] @ <url>` requirement. Anything else (a
directory, an sdist, a VCS URL, `-e`, a remote include, a requirement holding
`$`) fails the
step before anything is installed, printing
`manifest sources: <file>: '<line>' cannot be audited against the base branch's sources: only building it would give its name and version`
and `manifest sources: the manifests were NOT audited`.

**The base branch's sources.** For each such file, its base copy's index,
find-links, no-index and trusted-host options, its includes followed inside the
base tree, a relative find-links path made absolute in the workspace. A file
the base does not hold, or an unread base, has none, so pip's defaults and the
runner's own configuration apply. For each name,
`python -I -m pip index versions -vv --pre --ignore-requires-python --disable-pip-version-check <audit-options indexes> <base options> <name>`
asks whether those sources carry it, where `<audit-options indexes>` are the
`--index-url` and `--extra-index-url` values `audit-options` gives pip-audit
(spelled out in full, as `--index-url URL` or `--index-url=URL`), so the check
asks the indexes the extra audit resolves against. pip prints
`No matching distribution found` both for a name no source carries and for a
source it could not reach or read, so the name counts as absent only when pip
lists the locations it searched and every one of them answered
`404 Client Error`. Any other failure, an unreachable, refused or skipped page
or an ignored find-links location included, is retried after 15 and 30 seconds, printing
`manifest sources: attempt <n> of 3: pip index versions <name> exited <status>; retrying`,
and then fails the step with pip's output and
`manifest sources: pip index versions <name> exited <status> on all 3 attempts, so whether the base branch's sources carry it is unknown: the manifests were NOT audited`.
An absent name is dropped, printing
`manifest sources: dropped <name> from the audit of <file> against the base branch's sources, which do not carry it: it is audited only from the sources the pull request names`:
a package only the pull request's own source carries, such as a new private
package, is not audited against anything else. `pip index versions` leaves out
yanked releases and files built only for another platform than the runner's, so
a name whose only releases are yanked, or whose only files are for other
platforms, also reads as absent and is dropped. The other way round, pip lists
no location for a local find-links directory under `--no-index`, and a remote
find-links page that lacks the name answers 200, not 404, so under base sources
made only of those no name reads as absent: a package they lack, a new private
one included, fails the step instead of being dropped. pip's output prints with each
character outside `A-Z a-z 0-9 @ / . _ ~ + -` and the space as `?`.

**The extra audits.** For each file with kept requirements, a file under
`$RUNNER_TEMP` holds its base options and then those requirements, and the
install step audits it with
`pip-audit --progress-spinner off <audit-options> --requirement <file> <ignore-vulns>`,
printing `auditing <file> against the base branch's sources`, retried and
classified as every other audit. `--require-hashes`, `--disable-pip` and
`--no-deps` are left out of `<audit-options>` there: the derived file carries no
hashes and has to be resolved, which those options forbid. These audits run
right after the install and before every other audit, because a pip-audit run
on a source the pull request names can run that source's build code. When
pip-audit's own manifest has a new line, today's install from it could install
a pip-audit the pull request chose, so a virtual environment under
`$RUNNER_TEMP` is created first, pip-audit is installed into it from that
manifest's derived file, every requirement of which is behind any new line in
it (with `--only-binary=:all:` when `only-binary` is
`'true'`, without `--require-hashes`, retried as `install-retry` says), and the
extra audits use it; the install and audits below then run as before.

A version the base's sources do not serve (a `.post1` rebuild, say) fails that
audit's resolution, which is reported as a finding. So a pull request whose new
source line serves a name the base's sources already carry is audited against
those sources, and fails when they do not serve that version or it has an
advisory: a find-links rebuild of a known package can now fail the audit. That
is the one way this check changes a manifest that works under `v1.0.0`. A
manifest whose source lines are unchanged is audited exactly as before, and so
is every run whose payload carries neither a `pull_request` nor a
`merge_group` object (a push, a schedule, a dispatch): those read nothing and
audit nothing extra. So does a pull request whose manifests hold no source line
at all.

**What stays trusted.** A source line already on the base branch, on every
later run; the files and directories an unchanged source line names, which are
read from the pull request's tree, so a wheel swapped under an unchanged
`--find-links` directory or behind an unchanged path line is used as it is; and
every run whose payload carries neither a `pull_request` nor a `merge_group`
object.

## Retries

pip-audit resolves against PyPI and the advisory services over the network,
and a reset connection exits nonzero exactly like a real finding. A gate that
goes red for reasons unrelated to its subject is one people learn to ignore,
and a blanket retry would rerun a genuine finding before reporting it. So an
attempt is retried only on the failures `retry-on` names, matched over its
stdout and stderr together, and every other failure is reported at once.
Output with pip-audit's own `Found <n> known vulnerabilities` line is a finding
in every class, whatever else it holds: an advisory's description can mention a
network error.

`retry-on` picks one of three classes:

- `transport-and-service`: a 4xx check first. Output matching
  `4[0-9][0-9] Client Error` and not `429 (Client Error|Too Many Requests)`
  fails at once with `pip-audit failed with a non-retryable 4xx client error:`.
  A 4xx is the index answering about this request rather than about the
  network, and checking it first keeps the 429, the one 4xx that means "come
  back later", the only one retried. Then a retry on any of these, matched
  case-insensitively:
  - `connection (aborted|reset|error)|read timed out|temporary failure in name resolution|failed to establish a new connection|failed to resolve .*\(\[errno|\(connect timeout=`
  - `` Failed to upgrade `pip` ``, `Could not connect to (PyPI|OSV).*vulnerability feed` or `SSLEOFError\(`
  - `(^|[[:space:]])[[:alnum:]_.]*SSLError:`
  - `5[0-9][0-9] Server Error|502 Bad Gateway|503 Service Unavailable|504 Gateway Timeout|429 (Client Error|Too Many Requests)`
  - `(^|[[:space:]])(pip_audit\._service\.interface\.)?ServiceError:`
- `transport` retries only the first two groups above, case-insensitively.
  This includes a TLS peer closing the connection during the handshake.
  A certificate verification error alone does not trigger a retry. There is
  no 4xx check. Other failures, including 5xx and 429, count as findings.
- `index`: a 4xx check scoped to one line: a line matching
  `4[0-9][0-9] Client Error` (case-sensitive) that does not contain `429`
  fails at once. A 429 elsewhere in the output, such as an advisory version
  or another service's line, does not make that line retryable. Then a retry
  on
  `SSLError|Could not connect to (PyPI|OSV).*vulnerability feed|connection (abort|aborted|reset|error)|failed to establish a new connection|failed to resolve .*\(\[errno|\(connect timeout=|failed to upgrade .pip.|read timed out|temporary failure in name resolution|5[0-9][0-9] (Server Error|Bad Gateway|Service Unavailable|Gateway Timeout)|429 (Client Error|Too Many Requests)`
  (case-insensitive). It has no `ServiceError` pattern.

When pip-audit reports only that its pip upgrade failed, it hides pip's
diagnostic. All three modes retry that message even if the cause was local.

A retryable failure prints `attempt <n>: transport/service failure, retrying`
and the output's last 5 lines on stdout, then retries the same audit in
place, before any later one. Any other failure prints
`pip-audit reported findings:` and the output on stderr. The later audits still
run, so one run names every manifest's findings, and the step then fails. Only a
finding of the audits against the base branch's sources ends the step before the
audits that resolve the pull request's own.

pip-audit writes its report as JSON to a file (`PIP_AUDIT_FORMAT` and
`PIP_AUDIT_OUTPUT`), and the step prints it as the table of names, versions,
ids and fixed versions. A `--format` or `--output` in `audit-options`, or either
variable set by the job, still wins; a report that is not JSON prints as it is,
and its findings are then neither in the report below nor filed.

`audit-retry` picks one of two schedules:

- `three-attempts`: at most 3 attempts, sleeping `n * 15` seconds after
  attempt `n`, the third included (15, 30, 45).
- `window`: an attempt still running 45 seconds after it began is killed, and
  a killed attempt is retryable. After a retryable failure the step pauses 5,
  10, 20, 40 ... seconds, doubling, and starts another attempt only while the
  time since the first attempt plus the next pause stays within 75 seconds.
  The `timeout` command keeps the limit, or the action's own Node script on a
  runner without it, such as a stock macOS. A runner with neither fails the
  step before any install.

When the schedule allows no further attempt, the step prints
`pip-audit exhausted <n> attempts on <manifest> after a transport/service failure:`
and the last attempt's output on stderr, and fails.

## The npm and pnpm audits

With `npm` or `pnpm` in `ecosystems`, `actions/setup-node` sets up
`node-version` with `package-manager-cache: false`: setup-node v7.1.0 would
otherwise cache npm on its own whenever `package.json` names npm in
`packageManager`, and the action keeps no package cache, as it keeps no pip
cache, because a cache changes only the speed.

These steps run even when the Python audit in the same run failed, so one
ecosystem's finding never hides the other's; the action still fails when
either audit fails. Neither audit runs when the inputs are refused.

**What each manager runs.** Both audit the lockfile of the workspace, the
tree the job checked out, and neither installs, builds or executes any package
or any code from the repository.

The audit runs on a copy, never in the workspace: the step copies the lockfile
into a new directory under `$RUNNER_TEMP` and runs the manager there. A
committed `.npmrc` therefore affects neither audit, and pnpm takes only its
`audit` settings from `pnpm-workspace.yaml`, so no file a pull request adds can
route the advisory request through a proxy, trust a certificate, skip the
request or narrow what is audited. TLS trust and every network setting for the
audit, a proxy included, come from the runner's own configuration: the
environment (`HTTPS_PROXY`, `npm_config_*`, `pnpm_config_*`), the user and
global npmrc, and pnpm's global `config.yaml`. A self-hosted runner that
reached the registry through a `cafile`, `ca` or proxy setting in a committed
`.npmrc` now fails the audit as `unreachable` until that setting moves into the
runner's own configuration; an npm attempt that misses its proxy, or any
attempt killed at the time limit, is `transient`, so that audit fails after the
third.

- npm: nothing is installed. `package.json`, `package-lock.json` and
  `npm-shrinkwrap.json` are copied, each when present, and the npm that
  `node-version` bundles runs
  `npm audit --json --package-lock-only --offline=false --ignore-scripts=true --include=dev --include=optional --include=peer --workspaces=null`
  on the copy, which audits the lockfile without installing it. Before it,
  `npm config get workspace --workspaces=null` runs on the copy: npm refuses
  that command while the runner's configuration names a `workspace`, and no
  flag or environment variable clears one, so the step then prints npm's output
  and
  `npm config get workspace exited <code>: npm refused or failed the workspace check, as it does when its configuration names a workspace, which would audit only part of the lockfile — the lockfile was NOT audited, so this run reports nothing about it`
  and fails before the audit. A `workspace=` in the workspace's own `.npmrc`
  is not read, so the whole lockfile is audited.
- pnpm: `corepack enable`, then `corepack install --global pnpm@<pnpm-version>`,
  up to 3 attempts 10 seconds apart. A failed attempt prints
  `corepack install attempt <n> of 3 failed; retrying.`, and after the third
  the step prints
  `::error::Installing pnpm (corepack install of the pinned package manager) failed on all 3 attempts, so the job stopped before any step that uses pnpm.`
  and fails, and no audit runs. Then `pnpm --version` runs in the workspace,
  and so does `pnpm config get audit --json`, pnpm's own reading of the
  workspace's `audit` settings (an `auditConfig.ignoreGhsas` list among them),
  which becomes the copy's `pnpm-workspace.yaml` beside a copy of
  `pnpm-lock.yaml`. When that read fails, the step prints pnpm's stderr and
  `pnpm config get audit exited <code>: pnpm could not read the workspace's audit settings — the lockfile was NOT audited, so this run reports nothing about it`
  and fails. The audit is `pnpm audit --json` on the copy.

Each step that runs a manager also pins its settings in its own `env:`, which
outranks the runner's config files:

| Variable | Value | Why |
|---|---|---|
| `npm_config_registry`, `pnpm_config_registry` | `https://registry.npmjs.org/` | The advisories come from the public registry, not one a pull request names. |
| `npm_config_strict_ssl`, `pnpm_config_strict_ssl` | `true` | TLS checking cannot be turned off. |
| `npm_config_audit_level`, `pnpm_config_audit_level` | `low` | Every finding of severity low or above counts; a higher bar would hide findings. |
| `npm_config_ignore_scripts`, `pnpm_config_ignore_scripts` | `true` | Neither audit command runs lifecycle scripts today; the pin holds that if a later release changes it. |
| `COREPACK_ENABLE_PROJECT_SPEC` | `0` | corepack never downloads the release `packageManager` names. |
| `pnpm_config_ignore_pnpmfile` | `true` | No `.pnpmfile.cjs` runs. |
| `pnpm_config_optional` | `true` | An `optional: false` setting cannot drop optional dependencies from the audit. |
| `pnpm_config_lockfile_dir` | `.` | A `lockfileDir` setting cannot point the audit at another lockfile. |
| `pnpm_config_git_branch_lockfile` | `false` | A `gitBranchLockfile` setting cannot make the audit read a `pnpm-lock.<branch>.yaml` in place of `pnpm-lock.yaml`, on a branch or a detached HEAD. |
| `pnpm_config_merge_git_branch_lockfiles` | `false` | A `mergeGitBranchLockfiles` or `mergeGitBranchLockfilesBranchPattern` setting cannot fold a `pnpm-lock.<name>.yaml` over the versions `pnpm-lock.yaml` records. |

`--offline=false` sits on npm's command line rather than in `env:` because an
`offline=true` in the runner's npmrc or environment would otherwise make npm
skip the advisory request and report clean, and an uppercase
`NPM_CONFIG_OFFLINE` later in the environment overrides a lowercase pin.
`--ignore-scripts=true` is there too, because an uppercase
`NPM_CONFIG_IGNORE_SCRIPTS` overrides its pin the same way.

The lockfile must therefore sit at the workspace root, the directory the job
checked out: only the files named above are copied from there, so a lockfile
anywhere else is not found, and the audit fails as `unreadable` rather than
passing.

The audit also covers every package the lockfile records: a lockfile audit
that skips a dependency type or a workspace reports that part clean without
reading it. npm's command line outranks every config file, so its audit
command carries the selection as flags: `--include=dev --include=optional
--include=peer` undoes `omit=dev`, `omit=optional`, `omit=peer`,
`production=true` and `only=prod`, and `--workspaces=null` undoes
`workspaces=true` and `workspaces=false`. pnpm 12 reads `production` and `dev`
from no config file for `pnpm audit`, and its workspace filters only from its
command line.

**The time limit.** An attempt still running after 120 seconds is killed, so a
registry that accepts the connection and then stalls cannot hold the job:
npm's own `fetch-timeout` does not cover the TLS handshake. An attempt killed
before it wrote a whole report is `transient`, with the detail
`the audit was killed after 120 seconds without a report`. Three killed
attempts and their pauses take 7 minutes. The `timeout` command enforces the
limit where the runner has one, as GitHub's Linux and Windows runners do; on a
runner without it, such as a stock macOS, the action's own Node script kills
the attempt instead.

**Verdicts.** The report and the manager's stderr go to `audit.json` and
`audit.err` under `$RUNNER_TEMP`, never into the workspace. Each attempt is
one of five verdicts, printed as
`attempt <n> of 3, <command> exited <code>: <verdict> — <detail>`:

- `clean`: no finding of severity low or above, and exit 0. An npm report of
  `info` findings only is clean, as `npm audit --audit-level=low` passes it;
  pnpm leaves `info` out of its report. The step passes.
- `advisories`: an npm `vulnerabilities` entry of severity low or above, or a
  non-empty pnpm `advisories` map, whatever the exit status. The step prints
  one line per advisory and fails on the first attempt:
  `  <name> <severity>: <title> (vulnerable <range>) <GHSA id>` for npm, one
  per advisory in an entry's `via`, and
  `  <module_name> <severity>: <title> (vulnerable <vulnerable_versions>, patched <patched_versions>) <github_advisory_id>`
  for pnpm.
- `transient`: an npm error report whose `statusCode` is 429 or 500-599.
  Without a `statusCode`, npm's `request to <url> failed, reason:` diagnostic
  qualifies even when the reason is empty. Network timeouts, idle timeouts
  reading the response and the network diagnostics `ENOTFOUND`, `EAI_AGAIN`,
  `ECONNRESET`, `ECONNREFUSED`, `ETIMEDOUT` and `socket hang up` also qualify.
  A `request to <url> failed, reason:` diagnostic whose reason is a rejected
  certificate does not: it fails the same way on every attempt.
  For pnpm, the message must say `responded with <NNN>` only with 429 or 5xx
  statuses. The step retries after 30 seconds, at most 3 attempts in all,
  then fails with `<detail> — the advisory endpoint was still unavailable after 3 attempts`.
- `unreachable`: any other error report.
- `unreadable`: `audit.json` is not JSON and the attempt was not killed, the
  lockfile is missing, the report carries neither an error nor a findings
  field, or it carries no finding but the manager exited nonzero.

`unreachable` and `unreadable` fail at once with
`<detail> — the lockfile was NOT audited, so this run reports nothing about it`.
`transient`, `unreachable` and `unreadable` print `audit.err` first.

**The output filter.** Everything these steps print that comes from the
lockfile or a manager, every package name, version, title, range, error
message and line of `audit.err` or of `pnpm --version`, prints with each
character outside `A-Z a-z 0-9 @ / . _ ~ + -` and the space as `?`, one `?`
per Unicode code point. A version range (npm's `range`, pnpm's
`vulnerable_versions` and `patched_versions`) that wholly matches
`^[0-9A-Za-z.*<>=|, ~^+-]+$` prints as it is, so `>=4.0.0 <4.17.21` stays
readable; any other range is filtered too. So no lockfile byte or manager
output can start a workflow command, end a line, or carry a percent sign or a
colon into the log. The action's own messages and counts print as they are.

## The Cargo audit

With `cargo` in `ecosystems`, [cargo-audit](https://github.com/rustsec/rustsec/tree/main/cargo-audit)
checks every package of every `Cargo.lock` git tracks in the workspace, at any
depth, against the [RustSec advisories](https://rustsec.org/). As with the
JavaScript audits, it runs even when another ecosystem's audit failed. Every
lockfile is judged before the step fails, so one run names every finding.

**The tools.** `taiki-e/install-action`, pinned by commit, downloads the
cargo-audit release its own manifest names and checks it against the SHA-256
recorded there; with `fallback: none` it never builds one. `cargo` is the
runner's own, as GitHub's runners ship it. A job that needs another toolchain
installs it, as the default one, before this action.

**No code of the repository runs.** Nothing is built and no crate is
downloaded. cargo reads `.cargo/config.toml`, rustup `rust-toolchain.toml` and
cargo-audit `.cargo/audit.toml` from the working directory and its parents, and
each could name a program to run or an advisory to skip, so all of them run in
an empty directory under `$RUNNER_TEMP` and are given the workspace's files by
path. A repository whose manifests need a setting from its own
`.cargo/config.toml`, such as a private registry's index, passes it to the job
as the `CARGO_*` environment variable cargo reads for it; without it the audit
fails.

**The advisories** are a fresh shallow clone of
`https://github.com/RustSec/advisory-db` for each run, up to 3 attempts 30
seconds apart. A transfer slower than 1000 bytes a second for a minute has failed.
Each failure prints git's message. A repository that is not found, a rejected
certificate and any 4xx but 429 fail at once. After the last attempt the step
prints
`the RustSec advisories could not be fetched on attempt <n> of 3 — the lockfiles were NOT audited, so this run reports nothing about them`
and fails.

**Each lockfile** passes three checks:

1. `cargo update --workspace --locked` on the `Cargo.toml` beside it, which
   changes nothing and fails when the lockfile is missing, unreadable or not
   what the manifests of its workspace need. It asks the package index, and
   cargo itself retries a connection failure, a 429 or a 5xx, 8 times
   (`CARGO_NET_RETRY`). A failure prints
   `cargo update --workspace --locked exited <code>: cargo did not confirm that <lockfile> is there, readable and in step with its Cargo.toml`
   and cargo's message.
2. `cargo metadata --no-deps --offline`, which names the workspace. A lockfile
   that is not at its workspace's root is one cargo does not use, and fails.
3. `cargo-audit audit --json --no-fetch --stale --no-yanked` with the fetched
   advisories. Each finding prints as
   `  <crate> <version>: <title> (patched <versions>) <RUSTSEC id>`, or
   `(no patched version)`, below a line with their number. A report that is
   missing or cannot be read fails as `NOT audited`, whatever the exit status.

The step also fails when git tracks no `Cargo.lock`, and for every tracked
`Cargo.toml` that no tracked lockfile covers, printing
`<manifest>: no tracked Cargo.lock covers this manifest, so its dependencies were NOT audited`.
A manifest is covered when it is a member of a lockfile's workspace, or when
the lockfile holds a crate of its name and version as a local one outside the
workspace, as it does a `path` or `[patch]` crate.

RustSec's informational advisories (unmaintained, unsound and notice) and
yanked versions are not vulnerabilities and are not reported. Names, titles and
the tools' messages print through
[the output filter](#the-npm-and-pnpm-audits) of the JavaScript audits.

## The report and the issues

After every audit, the step "Report the vulnerabilities" names each
vulnerability of the run once, whatever ecosystem and database it came from,
on pull requests too:

```
CVE-2021-23337 (GHSA-35jh-r3h4-6jhm): Command Injection in lodash
  lodash 4.17.11 in package-lock.json: first fixed in 4.17.21
```

Findings that share an identifier are one vulnerability. One that comes without
a CVE, or without the version that fixes it, is looked up on `api.osv.dev`. It
then reads `no CVE assigned`, or `CVE unknown` when that service does not
answer.

A `push`, `schedule` or `workflow_dispatch` run on the default branch then files
one issue for each vulnerability. The title names the packages and the main
identifier: the CVE, else the GHSA, PYSEC or RUSTSEC id. The body holds the
description, each package's installed version, the files that bring it in, the
first version that fixes it or that none does, every identifier, and a link to
the run. Any other event or branch files nothing, and neither does a failure
that is no vulnerability or an advisory the audit ignores.

- **No second issue.** A vulnerability is left alone while an open issue has any
  of its identifiers in its title or in a line starting `Identifiers:`, whoever
  filed it. A mention elsewhere in a body does not count. When two runs file the
  same one at once, the later issue is closed as a duplicate. Once its issue is
  closed, a vulnerability that is still found gets a new one: except it, as
  [below](#an-advisory-with-no-fix-yet), instead.
- **The permission.** Filing needs `issues: write`. Without it the audit works
  the same, and a warning names the permission.
- **A failure to file** is a warning, and the next run tries again. The run is
  red for the vulnerability either way. One whose CVE could not be looked up is
  not filed until a run can.
- **The token.** The filing step holds it, runs only the action's own script and
  never runs on a pull request. It still shares the job's machine with the
  audits before it, which can run the build code of a package they resolve.

## An advisory with no fix yet

Add its id to `ignore-vulns` with a `#` comment on the same line naming the
advisory, why it cannot be fixed yet, and what would clear it:

```yaml
          ignore-vulns: |
            PYSEC-0000-00  # example: no fixed release; clears when 2.1 ships
```

The Cargo audit reads the same list: a `RUSTSEC` id, or the CVE or GHSA id of
the same advisory.

For pnpm, list the GHSA id under `auditConfig.ignoreGhsas` in
`pnpm-workspace.yaml`, which pnpm reads from the audited workspace. pnpm 12
reads that key as a deprecated name for `audit.ignore`; when a file sets both,
`audit.ignore` wins and pnpm warns, so a workspace that already has an
`audit.ignore` list adds the id there. npm has no ignore route: its audit
fails until the lockfile moves past the advisory.

Never silence the whole gate.

## Development and community

The audit workflow runs the action from the checkout so each pull request
exercises its own changes against this repository's dependency files.
A released pin would keep testing the previous implementation.

The coverage report uses the `ubuntu-latest-py3.15` cell. This label
also keys the run times in `.github/test-times.json`.

See the [Code of Conduct](CODE_OF_CONDUCT.md), and [SECURITY.md](SECURITY.md)
for private vulnerability reporting.

Licensed under [MITNC-1.1](LICENSE) (MIT + No Capture). It gives the MIT permissions to everyone except the AI labs its section 2 excludes, and is source-available, not OSI open source. Versions published under MIT stay under [MIT](LICENSES/MIT.txt).
