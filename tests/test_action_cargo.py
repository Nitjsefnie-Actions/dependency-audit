"""The Cargo lockfile audit, run through the action's own run: text and a real git index."""
import json
import subprocess

import pytest
from _action_harness import CLEAN, _run_action

STEP = 'Audit the Cargo lockfiles'
NOT_AUDITED = ' — the lockfile was NOT audited, so this run reports nothing about it'
CLONED = (0, '', '')
DOWN = (128, '', "fatal: unable to access 'x': The requested URL returned error: 503\n")
SMALLVEC = {'id': 'RUSTSEC-2021-0003', 'aliases': ['CVE-2021-25900', 'GHSA-43w2-9j62-hq99'],
            'title': 'Buffer overflow in insert_many'}
SMALLVEC_LINE = ('  smallvec 0.6.9: Buffer overflow in insert_many (patched >=0.6.14, <1.0.0 or'
                 ' >=1.6.1) RUSTSEC-2021-0003')


def finding(advisory, name='smallvec', version='0.6.9', patched=('>=0.6.14, <1.0.0', '>=1.6.1')):
    return {'package': {'name': name, 'version': version}, 'advisory': advisory,
            'versions': {'patched': list(patched), 'unaffected': []}}


def report(*findings):
    """The shape cargo-audit 0.23.0 prints (trimmed); an informational advisory is a warning."""
    return (1 if findings else 0, json.dumps({
        'vulnerabilities': {'found': bool(findings), 'count': len(findings),
                            'list': list(findings)},
        'warnings': {'unmaintained': [{'kind': 'unmaintained'}]}}), '')


def run_cargo(tmp_path, *lockfiles, files=(), clone=(CLONED,), tracked=True, **inputs):
    """``lockfiles`` are (directory, update, metadata, audit), metadata None for its own package."""
    root = tmp_path / 'workspace'
    plans = {'git': list(clone), 'cargo': [], 'cargo-audit': []}
    texts = dict(files) if isinstance(files, dict) else dict.fromkeys(files, 'text\n')
    for directory, update, metadata, audit in lockfiles:
        for name in ('Cargo.lock', 'Cargo.toml'):
            texts.setdefault(f'{directory}{name}', 'text\n')
        manifest = str(root / directory / 'Cargo.toml')
        plans['cargo'] += [update, metadata or (0, json.dumps({
            'workspace_root': str(root / directory), 'packages': [
                {'name': 'own', 'version': '0.1.0', 'manifest_path': manifest}]}), '')]
        plans['cargo-audit'].append(audit)

    def index(workspace):
        subprocess.run(['git', 'init', '-q'], cwd=workspace, check=True)
        if tracked and texts:
            subprocess.run(['git', 'add', '--', *texts], cwd=workspace, check=True)
    inputs.setdefault('ecosystems', 'cargo')
    return _run_action(tmp_path, texts, js_plans=plans, prepare=index, **inputs)


def test_every_tracked_lockfile_is_audited_from_an_empty_directory(tmp_path):
    run = run_cargo(tmp_path, ('', CLONED, None, report()),
                    ('tools/a b/', CLONED, None, report(finding(SMALLVEC))),
                    files=('.cargo/config.toml', 'rust-toolchain.toml'))
    assert (run.returncode, run.stderr) == (1, '')
    assert run.stdout.splitlines() == ['Cargo.lock: no known vulnerabilities',
                                       'tools/a b/Cargo.lock: 1 known vulnerability', SMALLVEC_LINE]
    assert [call.split()[0] for call, _ in run.js_env] == ['git'] + ['cargo', 'cargo',
                                                                     'cargo-audit'] * 2
    # cargo and rustup would run a program that a committed configuration names.
    assert {pins['dir'] for _, pins in run.js_env} == {'empty'}
    assert {pins.get('CARGO_NET_RETRY') for _, pins in run.js_env} == {'8'}


@pytest.mark.parametrize('ignored, status, printed', [
    ('RUSTSEC-2021-0003  # CVE-2020-1', 1,
     ['Cargo.lock: 1 known vulnerability, 1 ignored',
      '  x??error?? 1?0A: a?b (no patched version) RUSTSEC-2020-0001']),
    ('CVE-2021-25900 CVE-2020-1', 0, ['Cargo.lock: no known vulnerabilities, 2 ignored'])])
def test_an_advisory_is_ignored_by_id_or_alias_and_every_name_is_filtered(
        tmp_path, ignored, status, printed):
    hostile = {'id': 'RUSTSEC-2020-0001', 'aliases': ['CVE-2020-1'], 'title': 'a\nb'}
    run = run_cargo(tmp_path, ('', CLONED, None, report(
        finding(SMALLVEC), finding(hostile, 'x::error::', '1%0A', ()))), ignore_vulns=ignored)
    assert (run.returncode, run.stdout.splitlines()) == (status, printed), run.stderr


STALE = (101, '', '    Updating crates.io index\nerror: cannot update the lock file ::x\n'
         'help: remove the --locked flag\n')
BAD = (2, '', 'error: not found: ::x\n')
UPDATE = ('cargo update --workspace --locked exited 101: cargo did not confirm that Cargo.lock is'
          ' there, readable and in step with its Cargo.toml')


@pytest.mark.parametrize('update, metadata, audit, printed', [
    (STALE, None, report(finding(SMALLVEC)),
     [UPDATE, '  error? cannot update the lock file ??x', '  help? remove the --locked flag',
      'Cargo.lock: 1 known vulnerability', SMALLVEC_LINE]),
    (STALE, (101, '', 'error: bad\n'), BAD,
     [UPDATE, '  error? cannot update the lock file ??x', '  help? remove the --locked flag',
      'cargo metadata exited 101 on the Cargo.toml beside Cargo.lock', '  error? bad',
      'cargo-audit exited 2 without a finding or a clean report on Cargo.lock' + NOT_AUDITED,
      '  error? not found? ??x']),
    *((CLONED, None, (status, out, ''),
       [f'cargo-audit exited {status} without a finding or a clean report on Cargo.lock'
        + NOT_AUDITED]) for status, out in ((0, '{}'), (1, report()[1]), (0, 'null')))])
def test_a_lockfile_cargo_or_cargo_audit_does_not_accept_never_reads_as_clean(
        tmp_path, update, metadata, audit, printed):
    run = run_cargo(tmp_path, ('', update, metadata, audit))
    assert (run.returncode, run.stdout.splitlines()) == (1, printed), run.stderr


def test_a_lockfile_its_workspace_does_not_use_fails(tmp_path):
    root = str(tmp_path / 'workspace')
    run = run_cargo(tmp_path, ('', CLONED, None, report()), ('member/', CLONED, (0, json.dumps(
        {'workspace_root': root, 'packages': []}), ''), report()))
    assert run.returncode == 1 and 'cargo does not use member/Cargo.lock: ' in run.stdout


def test_a_manifest_without_a_tracked_lockfile_fails(tmp_path):
    crate = '[[package]]\nname = "{}"\nversion = "0.1.0"\n'
    files = {f'{name}/Cargo.toml': crate.format(crate_name).replace('[[package]]', '[package]')
             for name, crate_name in (('fuzz', 'fuzz'), ('twin', 'own'), ('vendor', 'patched'),
                                      ('registry', 'registry'))}
    files['Cargo.lock'] = (''.join(map(crate.format, ('own', 'patched', 'registry')))
                           + 'source = "registry+x"\n')
    run = run_cargo(tmp_path, ('', CLONED, None, report()), files=files)
    # Only a crate the lockfile holds as a local one outside its workspace is covered by name.
    assert (run.returncode, run.stdout.splitlines()) == (1, [
        'Cargo.lock: no known vulnerabilities',
        *(f'{name}/Cargo.toml: no tracked Cargo.lock covers this manifest, so its dependencies were'
          ' NOT audited' for name in ('fuzz', 'registry', 'twin'))])
    (tmp_path / 'untracked').mkdir()
    run = run_cargo(tmp_path / 'untracked', ('', CLONED, None, report()), tracked=False)
    assert (run.returncode, run.js_env) == (1, [])
    assert run.stdout.startswith('the workspace tracks no Cargo.lock')


@pytest.mark.parametrize('failures, sleeps, status', [
    ([DOWN, DOWN], [30, 30], 0), ([DOWN] * 3, [30, 30], 1),
    ([(128, '', "The requested URL returned error: 429\n")], [30], 0),
    *(([(128, '', f'fatal: {message}\n')], [], 1) for message in (
        "repository 'x' not found", 'SSL certificate problem',
        'The requested URL returned error: 403', 'The requested URL returned error: 428'))])
def test_only_a_transport_or_service_failure_of_the_advisory_fetch_is_retried(
        tmp_path, failures, sleeps, status):
    run = run_cargo(tmp_path, ('', CLONED, None, report()), clone=[*failures, CLONED])
    assert (run.returncode, run.sleeps) == (status, sleeps), run.stdout
    assert ('the lockfiles were NOT audited' in run.stdout) == bool(status)


@pytest.mark.parametrize('failing', ['', 'python', 'cargoaudit'])
def test_the_cargo_audit_follows_a_failed_python_audit_but_no_failed_setup(tmp_path, failing):
    run = run_cargo(tmp_path, ('', CLONED, None, report()), files=('requirements.txt',),
                    ecosystems='python cargo', failing_uses=[failing] * bool(failing),
                    audit_plan=['1|Found 1 known vulnerability' if not failing else CLEAN])
    assert run.returncode == 1
    assert run.outcomes[STEP] == ('skipped' if failing else 'success')
