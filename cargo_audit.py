"""Judge the Cargo audit of action.yml, which runs git, cargo and cargo-audit itself.

`judge DIRECTORY LOCKFILE UPDATE METADATA AUDIT` exits 1 unless what the lockfile's three
calls left in DIRECTORY is clean; `uncovered DIRECTORY` fails for each tracked Cargo.toml
without a lockfile; `filter FILE` prints FILE filtered.
"""
import json
import os
import re
import sys

try:
    import tomllib
except ImportError:  # Python 3.10: pip's vendored copy
    from pip._vendor import tomli as tomllib

sys.path.append(os.path.dirname(os.path.abspath(__file__)))  # which -I leaves out
from findings import record, requirement, safe  # pylint: disable=wrong-import-position

NOT_AUDITED = 'the lockfile was NOT audited, so this run reports nothing about it'


def read(directory, name):
    with open(os.path.join(directory, name), encoding='utf-8', errors='replace') as handle:
        return handle.read()


def print_filtered(text):
    for line in text.splitlines():
        if line.strip():
            print(f'  {safe(line)}')


def real(*parts):
    return os.path.normcase(os.path.realpath(os.path.join(*parts)))


def workspace(*parts):
    return real(os.environ['GITHUB_WORKSPACE'], *parts)


def toml(path):
    try:
        with open(workspace(path), 'rb') as handle:
            return tomllib.load(handle)
    except (OSError, ValueError):
        return {}  # cargo has refused it already


def in_step(directory, lockfile, update, metadata):
    """Whether cargo uses the lockfile as it is; records the manifests it covers."""
    if update != '0':
        print(f'cargo update --workspace --locked exited {update}: cargo did not confirm that'
              f' {safe(lockfile)} is there, readable and in step with its Cargo.toml')
        output = read(directory, 'update.txt')
        print_filtered(output[re.search(r'^error|\Z', output, re.M).start():] or output)
    if metadata != '0':
        print(f'cargo metadata exited {metadata} on the Cargo.toml beside {safe(lockfile)}')
        print_filtered(read(directory, 'metadata.err'))
        return False
    report = json.loads(read(directory, 'metadata.json'))
    if real(report['workspace_root']) != workspace(os.path.dirname(lockfile)):
        print(f'cargo does not use {safe(lockfile)}: its Cargo.toml belongs to a workspace rooted'
              ' in another directory')
        return False
    # A path or [patch] crate outside the workspace is locked without a source.
    members = [[package['name'], package['version']] for package in report['packages']]
    outside = [[crate['name'], crate['version']] for crate in toml(lockfile).get('package', [])
               if 'source' not in crate]
    covered = [real(report['workspace_root'], 'Cargo.toml'),
               *(real(package['manifest_path']) for package in report['packages']),
               *(crate for crate in outside if crate not in members)]
    with open(os.path.join(directory, 'covered'), 'a', encoding='utf-8') as handle:
        handle.writelines(f'{json.dumps(entry)}\n' for entry in covered)
    return update == '0'


def audited(directory, lockfile, status):
    """Whether cargo-audit read the lockfile and found nothing that is not ignored."""
    try:
        found = json.loads(read(directory, 'audit.json'))['vulnerabilities']['list']
        entries = [(entry['package'], entry['advisory'], entry['versions']['patched'])
                   for entry in found]
    except (ValueError, KeyError, TypeError):
        entries = None
    if entries is None or not entries and status != '0':
        print(f'cargo-audit exited {status} without a finding or a clean report on'
              f' {safe(lockfile)} — {NOT_AUDITED}')
        print_filtered(read(directory, 'audit.err'))
        return False
    ignored = {word for line in os.environ['DEPENDENCY_AUDIT_IGNORE_VULNS'].splitlines()
               for word in line.split('#')[0].split()}
    kept = [entry for entry in entries
            if not ignored & {entry[1]['id'], *entry[1]['aliases']}]
    skipped = f', {len(entries) - len(kept)} ignored' if len(kept) < len(entries) else ''
    print(f"{safe(lockfile)}: {len(kept) or 'no'} known"
          f" vulnerabilit{'y' if len(kept) == 1 else 'ies'}{skipped}")
    for package, advisory, patched in kept:
        fixed = f"patched {requirement(' or '.join(patched))}" if patched else 'no patched version'
        print(f"  {safe(package['name'])} {safe(package['version'])}: {safe(advisory['title'])}"
              f" ({fixed}) {safe(advisory['id'])}")
    record({'ids': [advisory['id'], *advisory['aliases']], 'title': advisory['title'],
            'package': package['name'], 'version': package['version'], 'source': lockfile,
            'fixed': patched} for package, advisory, patched in kept)
    return not kept


def judge(directory, lockfile, update, metadata, audit):
    # Both run: a lockfile out of step can hold a vulnerable crate too.
    checks = [in_step(directory, lockfile, update, metadata), audited(directory, lockfile, audit)]
    return 0 if all(checks) else 1


def uncovered(directory):
    entries = [json.loads(line) for line in read(directory, 'covered').splitlines()]
    covered = {entry for entry in entries if isinstance(entry, str)}
    failed = 0
    for name in read(directory, 'manifests').split('\0')[:-1]:
        if workspace(name) in covered:
            continue
        package = toml(name).get('package', {})
        if [package.get('name'), package.get('version', '0.0.0')] in entries:
            continue
        failed = 1
        print(f'{safe(name)}: no tracked Cargo.lock covers this manifest, so its dependencies'
              ' were NOT audited')
    return failed


if __name__ == '__main__':
    sys.stdout.reconfigure(encoding='utf-8')  # Windows' default cannot print the dash
    MODE, ARGUMENTS = sys.argv[1], sys.argv[2:]
    if MODE == 'filter':
        print_filtered(read('', ARGUMENTS[0]))
    else:
        sys.exit(judge(*ARGUMENTS) if MODE == 'judge' else uncovered(*ARGUMENTS))
