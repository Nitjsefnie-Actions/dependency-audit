"""Plan the audits a pull request's new package source lines call for.

Run before anything is installed (standard library only) by action.yml's step
"Compare the manifests' package sources with the base branch"; README.md's
"Package sources a pull request adds" states every rule. Lines are built as
pip 26.2's `req_file.py` builds them. Modes: `plan ATTEMPT FILE...` (75 asks
for a retry), `check ARGS STATUS ATTEMPT`, `finish`. Every printed line starts
with the action's own words.
"""
import http.client
import json
import os
import posixpath
import re
import shlex
import shutil
import sys
import tarfile
import urllib.error
import urllib.parse
import urllib.request
import zlib
from collections import namedtuple

PLAIN, BENIGN, INCLUDE, INDEX, PATH, UNKNOWN = (
    'plain', 'benign', 'include', 'index', 'path', 'unknown')
EDITABLE = 'editable'
# Every option pip 26.2 accepts in a requirements file, so prefixes resolve as there.
OPTIONS = {
    'index-url': INDEX, 'pypi-url': INDEX, 'extra-index-url': INDEX, 'no-index': INDEX,
    'find-links': INDEX, 'trusted-host': INDEX, 'editable': EDITABLE,
    'requirement': INCLUDE, 'constraint': INCLUDE,
    'no-binary': BENIGN, 'only-binary': BENIGN, 'prefer-binary': BENIGN,
    'require-hashes': BENIGN, 'no-require-hashes': BENIGN, 'pre': BENIGN,
    'all-releases': BENIGN, 'only-final': BENIGN, 'use-feature': BENIGN,
    'hash': BENIGN, 'config-settings': BENIGN,
}
FLAGS = {'no-index', 'prefer-binary', 'require-hashes', 'no-require-hashes', 'pre'}
SHORT = {'i': 'index-url', 'c': 'constraint', 'r': 'requirement', 'e': 'editable',
         'f': 'find-links', 'C': 'config-settings'}
PER_REQUIREMENT = {'hash', 'config-settings'}  # the options pip keeps on a requirement line
KEYS = {INCLUDE, INDEX, PATH, UNKNOWN}
Entry = namedtuple('Entry', 'path line kind requirement constraint')
ARCHIVES = ('.whl', '.zip', '.tar.gz', '.tgz', '.tar', '.tar.bz2', '.tbz', '.tar.xz',
            '.txz', '.tlz', '.tar.lz', '.tar.lzma')
NAME = r'[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?'
SPECS = r'\s*(?:===|==|!=|~=|<=|>=|<|>)\s*[A-Za-z0-9.*+!_-]+\s*'
SPECS = rf'{SPECS}(?:,{SPECS})*'
PLAIN_RE = re.compile(rf'\s*{NAME}\s*(?:\[\s*(?:{NAME}\s*(?:,\s*{NAME}\s*)*)?\])?\s*'
                      rf'(?:{SPECS}|\(\s*{SPECS}\s*\))?\s*')
# PEP 427: name-version(-build)?-python-abi-platform.whl
WHEEL = re.compile(r'([A-Za-z0-9][A-Za-z0-9._]*)-([A-Za-z0-9.!+_]+)(?:-\d[^-]*)?-[^-]+-[^-]+-[^-]+'
                   r'\.whl', re.I)
COMMENT = re.compile(r'(^|\s+)#.*$')
CODING = re.compile(rb'coding[:=]\s*([-\w.]+)')
BOMS = ((b'\xef\xbb\xbf', 'utf-8'), (b'\x00\x00\xfe\xff', 'utf-32-be'),
        (b'\xff\xfe\x00\x00', 'utf-32-le'), (b'\xfe\xff', 'utf-16-be'), (b'\xff\xfe', 'utf-16-le'))
PREFIX = 'manifest sources: '


class FetchError(Exception):
    """The base tree could not be read."""

    def __init__(self, reason, retryable):
        super().__init__(reason)
        self.retryable = retryable


def safe(text):
    """Text that can neither start a workflow command nor end a line."""
    return re.sub(r'[^A-Za-z0-9@/._~+\- ]', '?', text)


def decode(data):
    """As pip decodes it; where pip would fail, U+FFFD makes the line a source line."""
    for bom, encoding in BOMS:
        if data.startswith(bom):
            return data[len(bom):].decode(encoding, 'replace')
    for line in data.split(b'\n')[:2]:
        declared = CODING.search(line) if line[:1] == b'#' else None
        if declared:
            try:
                return data.decode(declared.group(1).decode('ascii'))
            except (LookupError, UnicodeDecodeError):
                break
    return data.decode('utf-8', 'replace')


def logical_lines(text):
    """pip's preprocess, whitespace runs collapsed."""
    joined, pending = [], []
    for line in text.splitlines():
        if line.endswith('\\') and not COMMENT.match(line):
            pending.append(line.strip('\\'))
            continue
        if COMMENT.match(line):
            line = ' ' + line
        joined.append(''.join(pending) + line)
        pending = []
    if pending:
        joined.append(''.join(pending))
    lines = (COMMENT.sub('', line).strip() for line in joined)
    return [' '.join(line.split()) for line in lines if line]


def option(word):
    """optparse's long-option lookup."""
    if word in OPTIONS:
        return word
    matches = [name for name in OPTIONS if name.startswith(word)]
    return matches[0] if word and len(matches) == 1 else None


def options(text):
    """[(option, value)], or None where pip would refuse the text."""
    try:
        words = shlex.split(text)
    except ValueError:
        return None
    parsed = []
    while words:
        word = words.pop(0)
        if word.startswith('--') and word != '--':
            name, equals, value = word[2:].partition('=')
            name = option(name)
            if name is None or name in FLAGS and equals:
                return None
            if name not in FLAGS and not equals:
                if not words:
                    return None
                value = words.pop(0)
        elif word.startswith('-') and word[1:2] in SHORT:
            name, value = SHORT[word[1]], word[2:]
            if not value:
                if not words:
                    return None
                value = words.pop(0)
        else:
            return None  # a stray word, `--`, or an unknown short option
        parsed.append((name, value))
    return parsed


def split(line):
    """pip's break_args_options."""
    words = line.split(' ')
    first = next((index for index, word in enumerate(words) if word.startswith('-')), len(words))
    return ' '.join(words[:first]), options(' '.join(words[first:]))


def plain(requirement):
    """A name requirement, never a path or URL."""
    specifier = requirement.split(';', 1)[0].strip()
    bare = re.sub(r'\[[^\]]*\]$', '', specifier).lower()
    if any(name.lower().endswith(ARCHIVES) for name in (specifier, bare)):
        return False
    return PLAIN_RE.fullmatch(specifier) is not None


def classify(line):
    """(kind, requirement or None, [(local include, through -c)])."""
    requirement, parsed = split(line)
    if requirement:
        known = parsed is not None and '$' not in line and all(
            name in PER_REQUIREMENT for name, _ in parsed)
        return (PATH if not plain(requirement) else PLAIN if known else UNKNOWN), requirement, []
    if parsed is None or '$' in line:  # pip substitutes ${NAME}
        return UNKNOWN, None, []
    kinds = {OPTIONS[name] for name, _ in parsed}
    targets = [(value, name == 'constraint') for name, value in parsed if OPTIONS[name] == INCLUDE]
    if EDITABLE in kinds or any(re.match(r'(http|https|file):', target, re.I)
                                for target, _ in targets):
        return PATH, line, []
    return (INDEX if INDEX in kinds else INCLUDE if targets else BENIGN), None, targets


def walk(read, start):
    """[Entry] over start and its local includes, as pip resolves them.

    Each file is read once per kind of reach: one reached by -c and by -r is
    walked both ways, since pip installs from the -r reach.
    """
    entries, visited = [], set()

    def visit(path, constraint):
        path = posixpath.normpath(path.replace(os.sep, '/'))
        data = None if (path, constraint) in visited else read(path)
        if data is None:
            return
        visited.add((path, constraint))
        for line in logical_lines(decode(data)):
            kind, requirement, targets = classify(line)
            entries.append(Entry(path, line, kind, requirement, constraint))
            for target, through_c in targets:
                visit(posixpath.join(posixpath.dirname(path), target), through_c)

    visit(start, False)
    return entries


def read_workspace(path):
    if not os.path.isfile(path):
        return None
    with open(path, 'rb') as handle:
        return handle.read()


def pyproject_requirements(data, project, extras):
    if data is None or not (project or extras):
        return []
    try:
        import tomllib  # pylint: disable=import-outside-toplevel
    except ImportError:  # Python 3.10: pip's vendored copy
        from pip._vendor import tomli as tomllib  # pylint: disable=import-outside-toplevel
    table = tomllib.loads(data.decode('utf-8')).get('project', {})
    lines = list(table.get('dependencies', [])) if project else []
    for group in (table.get('optional-dependencies', {}).values() if extras else ()):
        lines += group
    return [' '.join(line.split()) for line in lines]


def pyproject_entries(data, project, extras):
    """pyproject.toml's direct references the audit reads."""
    return [Entry('pyproject.toml', line, PATH, line, False)
            for line in pyproject_requirements(data, project, extras) if '@' in line]


def convert(requirement):
    """The name requirement to audit, or None when only a build would know it."""
    if plain(requirement):
        return requirement
    location, marker = (re.split(r'\s*;\s*', requirement, maxsplit=1) + [''])[:2]
    named = re.match(rf'\s*{NAME}\s*(\[\s*{NAME}\s*(?:,\s*{NAME}\s*)*\])?\s*@', location)
    extras = re.sub(r'\s', '', named.group(1) or '') if named else ''
    filename = urllib.parse.unquote(re.split(r'[/\\]', location.strip().split('#')[0])[-1])
    wheel = WHEEL.fullmatch(filename.split('?')[0])
    if wheel is None:
        return None
    pin = f"{wheel.group(1)}{extras}=={wheel.group(2).split('+')[0]}"
    return f'{pin} ; {marker.strip()}' if marker.strip() else pin


def event_base():
    """(repository, branch), or None for an event that is not compared."""
    path = os.environ.get('GITHUB_EVENT_PATH')
    with open(path or os.devnull, encoding='utf-8') as handle:
        event = json.loads(handle.read() or '{}')
    if isinstance(event.get('pull_request'), dict):
        base = event['pull_request']['base']
        return base['repo']['full_name'], base['ref']
    if isinstance(event.get('merge_group'), dict):
        ref = event['merge_group']['base_ref']
        return event['repository']['full_name'], ref.removeprefix('refs/heads/')
    return None


def base_reader(repository, ref, archive_path):
    """read(path) over the base branch's tip, which `base.sha` does not follow."""
    url = '{}/repos/{}/tarball/{}'.format(os.environ['GITHUB_API_URL'].rstrip('/'), repository,
                                          urllib.parse.quote(ref, safe='/'))
    request = urllib.request.Request(url)
    # Unredirected: never sent to the archive host the API redirects to.
    request.add_unredirected_header('Authorization',
                                    f"Bearer {os.environ['DEPENDENCY_AUDIT_TOKEN']}")
    try:
        with urllib.request.urlopen(request, timeout=60) as response, \
                open(archive_path, 'wb') as handle:
            shutil.copyfileobj(response, handle)
        archive = tarfile.open(archive_path)  # pylint: disable=consider-using-with
        members = {posixpath.normpath(member.name.partition('/')[2]): member
                   for member in archive.getmembers() if member.isfile() or member.issym()}
    except urllib.error.HTTPError as error:
        retryable = error.code == 429 or 500 <= error.code <= 599
        raise FetchError(f'the tarball endpoint answered {error.code}', retryable) from error
    except (OSError, EOFError, tarfile.TarError, http.client.HTTPException, zlib.error) as error:
        raise FetchError(f'no HTTP status, {type(error).__name__}', True) from error

    def read(path):
        """Bytes through in-tree symlinks, as git checks them out; else None."""
        if re.match(r'/|[A-Za-z]:', path):  # outside the tree
            return None
        parts, resolved, hops = path.split('/'), '', 0
        while parts:
            resolved = posixpath.join(resolved, parts.pop(0))
            member = members.get(resolved)
            if member is not None and member.issym():
                target = posixpath.normpath(posixpath.join(posixpath.dirname(resolved),
                                                           member.linkname))
                hops += 1
                if hops > 40 or target.startswith('/'):  # a '..' target matches no member
                    return None
                parts, resolved = [part for part in target.split('/') if part != '.'] + parts, ''
        member = members.get(resolved)
        content = archive.extractfile(member) if member and member.isfile() else None
        return content.read() if content else None
    return read


def base_options(entries):
    """The source options of a base closure."""
    found = []
    for path, line, kind, _, _ in entries:
        for name, value in (split(line)[1] or [] if kind == INDEX else []):
            if name == 'find-links' and not re.match(r'(https?|file):', value, re.I):
                workspace = os.environ.get('GITHUB_WORKSPACE') or os.getcwd()
                value = os.path.normpath(os.path.join(workspace, posixpath.dirname(path), value))
            if OPTIONS[name] == INDEX:
                found.append((f'--{name}', None if name == 'no-index' else value))
    return found


def plan(attempt, files):
    """Write plan.json and a `pip index versions` argument file per name."""
    base = event_base()
    if base is None:
        return 0
    environ = os.environ.get
    directory = os.path.join(environ('RUNNER_TEMP', ''), 'dependency-audit-sources')
    labels = dict.fromkeys(posixpath.normpath(file.replace(os.sep, '/')) for file in files)
    heads = {label: walk(read_workspace, label) for label in labels}
    heads['pyproject.toml'] = pyproject_entries(
        read_workspace('pyproject.toml'), environ('DEPENDENCY_AUDIT_PROJECT') == 'true',
        environ('DEPENDENCY_AUDIT_PYPROJECT_EXTRAS') == 'true')
    if not any(entry.kind in KEYS for entries in heads.values() for entry in entries):
        return 0
    read = None
    try:
        if not (environ('GITHUB_API_URL') and environ('DEPENDENCY_AUDIT_TOKEN')):
            raise FetchError('no GITHUB_API_URL or job token', False)
        read = base_reader(*base, os.path.join(directory, 'base.tar'))
    except FetchError as error:
        if error.retryable and int(attempt) < 3:
            print(f"{PREFIX}attempt {attempt} of 3: the base branch's tree could not be read"
                  f' ({error}); retrying')
            return 75
        print(f"{PREFIX}the base branch's tree could not be read ({error}), so every package"
              ' source line counts as new')
    read = read or (lambda _: None)
    # Each head path's lines on the base, with no include walk there.
    base_lines = {'pyproject.toml': {entry.line for entry in pyproject_entries(
        read('pyproject.toml'), True, True)}}
    for entries in heads.values():
        for entry in entries:
            if entry.path not in base_lines:
                base_lines[entry.path] = set(logical_lines(decode(read(entry.path) or b'')))
    pip_audit = posixpath.normpath(environ('DEPENDENCY_AUDIT_PIP_AUDIT_REQUIREMENTS', ''))
    # The indexes audit-options hands pip-audit, so the name check asks what the audit asks.
    words, asked = environ('DEPENDENCY_AUDIT_AUDIT_OPTIONS', '').split(), []
    for index, word in enumerate(words):
        name, equals, value = word.partition('=')
        if name in ('--index-url', '--extra-index-url'):
            asked += [name, *([value] if equals else words[index + 1:index + 2])]
    audits, unconvertible, checks = [], [], {}
    for label, entries in heads.items():
        new = [entry for entry in entries
               if entry.kind in KEYS and entry.line not in base_lines[entry.path]]
        if not new:
            continue
        # Only a new option, include or unparsed line puts the rest behind it (any new line,
        # in pip-audit's own manifest), and a constraint's requirement only when new itself.
        everything = label == pip_audit or any(entry.kind != PATH for entry in new)
        behind = dict.fromkeys(entry for entry in entries if entry.requirement is not None and (
            entry in new or everything and not entry.constraint))
        sources = base_options(walk(read, label)) if label != 'pyproject.toml' else []
        requirements = []
        for entry in behind:
            converted = convert(entry.requirement)
            if converted is None:
                unconvertible.append(f"{PREFIX}{entry.path}: '{entry.line}' cannot be audited"
                                     " against the base branch's sources: only building it"
                                     ' would give its name and version')
                continue
            argv = ('--pre', '--ignore-requires-python', '--disable-pip-version-check', *asked,
                    *(word for pair in sources for word in pair if word is not None),
                    re.findall(NAME, converted)[0])
            requirements.append((converted, checks.setdefault(argv, f'check-{len(checks):03}.txt')))
        audits.append({'label': label, 'pip_audit': label == pip_audit,
                       'requirements': list(dict.fromkeys(requirements)), 'options': sources})
    for message in unconvertible:
        print(message)
    if unconvertible:
        print(f'{PREFIX}the manifests were NOT audited')
        return 1
    for argv, name in checks.items():  # LF: bash's read keeps a CR in the argument
        with open(os.path.join(directory, name), 'w', encoding='utf-8', newline='\n') as handle:
            handle.write(''.join(f'{word}\n' for word in argv))
    with open(os.path.join(directory, 'plan.json'), 'w', encoding='utf-8') as handle:
        json.dump(audits, handle)
    return 0


def check(path, status, attempt):
    """Mark an absent name, on pip's word that every location it searched answered 404.

    Any other failure (unreachable, skipped, ignored, refused, unrecognised) is retried.
    """
    with open(path, encoding='utf-8') as handle:
        name = handle.read().splitlines()[-1]
    with open(path[:-4] + '.out', encoding='utf-8', errors='replace') as handle:
        output = handle.read()
    listed = re.search(r'^\d+ location\(s\) to search for versions of .*:\n((?:\* .*\n?)*)',
                       output, re.M)
    locations = set(re.findall(r'^\* (\S+)', listed.group(1), re.M)) if listed else set()
    answered = set(re.findall(r'Could not fetch URL (\S+): 404 Client Error: ', output))
    if status == '0':
        return 0
    if 'No matching distribution found for' in output and locations and locations <= answered:
        open(path[:-4] + '.absent', 'w', encoding='utf-8').close()
        return 0
    if int(attempt) < 3:
        print(f'{PREFIX}attempt {attempt} of 3: pip index versions {name} exited {status};'
              ' retrying')
        return 75
    for line in output.splitlines():
        print(f'{PREFIX}{safe(line)}')
    print(f"{PREFIX}pip index versions {name} exited {status} on all 3 attempts, so whether the"
          " base branch's sources carry it is unknown: the manifests were NOT audited")
    return 1


def finish():
    """Write each derived file: base options, then kept requirements."""
    directory = os.path.join(os.environ.get('RUNNER_TEMP', ''), 'dependency-audit-sources')
    if not os.path.exists(os.path.join(directory, 'plan.json')):
        return 0
    with open(os.path.join(directory, 'plan.json'), encoding='utf-8') as handle:
        audits = json.load(handle)
    listed = []
    for number, audit in enumerate(audits):
        kept = []
        for requirement, check_file in audit['requirements']:
            if os.path.exists(os.path.join(directory, check_file[:-4] + '.absent')):
                print(f"{PREFIX}dropped {re.findall(NAME, requirement)[0]} from the audit of"
                      f" {audit['label']} against the base branch's sources, which do not carry"
                      " it: it is audited only from the sources the pull request names")
            else:
                kept.append(requirement)
        derived = os.path.join(directory, f'derived-{number:03}.txt').replace(os.sep, '/')
        with open(derived, 'w', encoding='utf-8') as handle:
            handle.writelines(f'{name} {shlex.quote(value)}\n' if value else f'{name}\n'
                              for name, value in audit['options'])
            handle.writelines(f'{requirement}\n' for requirement in kept)
        if kept:
            listed.append(f"{derived}\t{audit['label']}\n")
        if audit['pip_audit']:
            with open(os.path.join(directory, 'pip-audit.txt'), 'w', encoding='utf-8') as handle:
                handle.write(derived)
    with open(os.path.join(directory, 'audits.txt'), 'w', encoding='utf-8', newline='\n') as handle:
        handle.writelines(listed)
    return 0


if __name__ == '__main__':
    MODE, ARGUMENTS = sys.argv[1], sys.argv[2:]
    sys.exit(plan(ARGUMENTS[0], ARGUMENTS[1:]) if MODE == 'plan'
             else check(*ARGUMENTS) if MODE == 'check' else finish())
