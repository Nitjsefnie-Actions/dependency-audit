"""What the action audits and how, run through its own run: text."""
from pathlib import Path

import pytest
from _action_harness import (
    _TIME_FUNCTIONS, CLEAN, INSTALLED, _audited, _requirements, _run_action)


# --- Manifest expansion (rule 4) and progress (rule 13). ---

EXPANDED = ('b/requirements-z.txt', 'b/requirements-a.txt', 'a/req-2.txt', 'a/req-1.txt',
            'a/other.txt', 'requirements-root.txt')


# Each pattern's matches in sorted order, the patterns in the order given; a
# literal must exist, and no match at all names the patterns and installs nothing.
@pytest.mark.parametrize('files, manifests, audited, refusal', [
    *((EXPANDED, separator.join(('b/requirements*.txt', 'a/req-?.txt')) + '\n',
       ['b/requirements-a.txt', 'b/requirements-z.txt', 'a/req-1.txt', 'a/req-2.txt'], [])
      for separator in (' ', '\n  ')),
    (('requirements.txt', 'requirements-b.txt', 'requirements-a.txt', 'other.txt',
      'sub/requirements-c.txt', 'requirements-a.in'), None,
     ['requirements-a.txt', 'requirements-b.txt', 'requirements.txt'], []),
    (('requirements.txt',), 'requirements.txt requirements-dev.txt', [], ['requirements-dev.txt']),
    (('other.txt',), 'a/*.txt b/req-?.txt c/[ab].txt', [],
     ['a/*.txt b/req-?.txt c/[ab].txt', 'nothing to audit'])])
def test_patterns_expand_in_the_order_given_and_each_in_sorted_order(
        tmp_path, files, manifests, audited, refusal):
    inputs = {} if manifests is None else {'manifests': manifests}
    run = _run_action(tmp_path, files, [CLEAN] * 4, **inputs)
    assert (run.returncode, _audited(run)) == (1 if refusal else 0, audited), run.stderr
    assert [line for line in run.stdout.splitlines() if line.startswith('auditing ')] == [
        f'auditing {manifest}' for manifest in audited]
    assert all(text in run.stderr for text in refusal) and (run.pips == []) == bool(refusal)
    assert all('--ignore-vuln' not in argv for argv in run.audits)  # none given


def test_a_matched_name_holding_a_glob_character_is_audited_as_itself(tmp_path):
    run = _run_action(tmp_path, ('requirements[x].txt', 'requirementsx.txt'), [CLEAN] * 2)
    assert run.returncode == 0, run.stderr
    assert sorted(_audited(run)) == ['requirements[x].txt', 'requirementsx.txt']


# --- What is audited, and how (rules 1 and 5 to 8). ---

PYPROJECT = '''[project]
name = "example"
version = "1"
dependencies = ["not-an-extra"]

[project.optional-dependencies]
web = ["requests>=2.32", "rich"]
docs = ["sphinx==8.1.3"]
'''

TEST_MANIFEST = '''iniconfig==2.0.0 \\
    --hash=sha256:aaaa
pytest @ https://example.invalid/wheels/pytest-9.2.0{plus}osc1-py3-none-any.whl \\
    --hash=sha256:bbbb
'''


def run_local(tmp_path, plan, manifest=TEST_MANIFEST.format(plus='+'), **inputs):
    files = {'requirements-dev.txt': 'x\n', 'requirements-test.txt': manifest}
    return _run_action(tmp_path, files, plan, manifests='requirements-dev.txt',
                       local_version_manifest='requirements-test.txt', **inputs)


# The local-version pin spelled with %2B and with a plain +, with and without extras.
@pytest.mark.parametrize('plus, extras, audits', [('%2B', 'true', 5), ('+', 'false', 4)])
def test_audit_options_and_ignore_vulns_reach_every_invocation(tmp_path, plus, extras, audits):
    files = {'pyproject.toml': PYPROJECT, 'requirements-dev.txt': 'x\n',
             'requirements-test.txt': TEST_MANIFEST.format(plus=plus)}
    run = _run_action(tmp_path, files, [CLEAN] * audits, manifests='requirements-dev.txt',
                      audit_options='--disable-pip\n --require-hashes', project='true',
                      pyproject_extras=extras, local_version_manifest='requirements-test.txt',
                      ignore_vulns='PYSEC-2024-1  # tracked in #123; clears when 2.1 ships\n'
                                   '# a whole-line comment\n  GHSA-aaaa-bbbb-cccc\n')
    assert (run.returncode, len(run.audits)) == (0, audits), run.stderr
    for argv in run.audits:  # ignore-vulns in order, without their comments
        assert argv[:4] == ['--progress-spinner', 'off', '--disable-pip', '--require-hashes']
        assert argv.count('--ignore-vuln') == 2
        assert argv[-4:] == ['--ignore-vuln', 'PYSEC-2024-1', '--ignore-vuln',
                             'GHSA-aaaa-bbbb-cccc']


@pytest.mark.parametrize('extras', ['false', 'true'])
def test_the_project_then_its_extras_are_audited_before_the_manifests(tmp_path, extras):
    run = _run_action(tmp_path, {'pyproject.toml': PYPROJECT, 'requirements.txt': 'x\n'},
                      [CLEAN] * 3, project='true', pyproject_extras=extras)
    assert run.returncode == 0, run.stderr
    listed = f'{run.runner_temp}/dependency-audit-extras.txt'
    assert run.audits == [['--progress-spinner', 'off', '.']] + [
        ['--progress-spinner', 'off', '--requirement', name]
        for name in [listed] * (extras == 'true') + ['requirements.txt']]
    assert run.stdout.index('auditing the project (pyproject.toml)') \
        < run.stdout.index('auditing requirements.txt')
    if extras == 'true':
        assert Path(listed).read_text(encoding='utf-8').splitlines() == [
            'requests>=2.32', 'rich', 'sphinx==8.1.3']
        assert 'requests>=2.32\nrich\nsphinx==8.1.3\n' in run.stdout


@pytest.mark.parametrize('pyproject', ['[project]\nname = "example"\n',
                                       '[project.optional-dependencies]\n'])
def test_a_pyproject_with_no_extras_fails(tmp_path, pyproject):
    run = _run_action(tmp_path, {'pyproject.toml': pyproject, 'requirements.txt': 'x\n'},
                      [CLEAN] * 2, pyproject_extras='true')
    assert (run.returncode, run.audits) == (1, [])
    assert 'pyproject.toml declares no extras' in run.stderr


@pytest.mark.parametrize('plus', ['%2B', '+'])
def test_a_local_version_manifest_is_audited_with_its_public_release_on_osv(tmp_path, plus):
    run = run_local(tmp_path, [CLEAN, '0|osv: file clean', '0|osv: release clean'],
                    TEST_MANIFEST.format(plus=plus))
    assert run.returncode == 0, run.stderr
    derived = _requirements(run.audits[2])[0]
    assert derived == f'{run.runner_temp}/dependency-audit-local-version.txt'
    assert Path(derived).read_text(encoding='utf-8') == 'pytest==9.2.0\n'
    assert run.audits[1:] == [
        ['--progress-spinner', 'off', '--vulnerability-service', 'osv',
         '--requirement', 'requirements-test.txt'],
        ['--progress-spinner', 'off', '--vulnerability-service', 'osv', '--no-deps',
         '--disable-pip', '--requirement', derived]]
    assert 'pytest==9.2.0\n' in run.stdout
    assert 'osv: file clean\nosv: release clean\n' in run.stdout


@pytest.mark.parametrize('manifest', [
    'iniconfig==2.0.0 \\\n    --hash=sha256:aaaa\n',
    TEST_MANIFEST.format(plus='%2B') + TEST_MANIFEST.format(plus='+').replace('pytest', 'pluggy')])
def test_a_local_version_manifest_without_exactly_one_wheel_pin_fails(tmp_path, manifest):
    run = run_local(tmp_path, [CLEAN] * 3, manifest)
    assert (run.returncode, run.audits) == (1, [])
    assert 'requirements-test.txt does not pin exactly one local-version wheel' in run.stderr


# pip-audit itself leaves these out; it refuses two versions of a name in one unresolved call.
def test_a_requirement_for_another_platform_is_audited_by_its_pin_or_named(tmp_path):
    other, old, new = '; sys_platform == "another"', 1, 2
    files = {'requirements.txt': 'here ; sys_platform != "another"\n-r more.txt\n'
                                 f'twice=={old}{other}\n',
             'more.txt': f'Twice=={new}{other} \\\n  --hash=sha256:aaaa\nloose>{old}{other}\n'
                         f'wheel @ https://x/wheel-{new}%2Bosc1-py3-none-any.whl {other}\n',
             'pyproject.toml': PYPROJECT.replace('"not-an-extra"', f"'twice=={old}{other}'")}
    run = _run_action(tmp_path, files, [CLEAN] * 5, project='true', manifests='requirements.txt',
                      audit_options='--require-hashes')
    pins = [f'{run.runner_temp}/dependency-audit-others-{number}.txt' for number in ('000', '001')]
    assert (run.returncode, _audited(run)) == (0, ['.', pins[0], 'requirements.txt', *pins])
    assert all(run.audits[call][2:4] == ['--no-deps', '--disable-pip'] for call in (1, 3, 4))
    assert [Path(pin).read_text(encoding='utf-8') for pin in pins] == [
        f'twice=={new}\nwheel=={new}\n', f'twice=={old}\n']
    assert f"NOT audited: requirements.txt: 'loose>{old}{other}': " in run.stdout


# The file and its derived release are one attempt, the release audited only
# once the file passes; under window the pair shares one 45-second budget.
@pytest.mark.parametrize('plan, retry, audited, timeouts, sleeps, refusal', [
    ([CLEAN, CLEAN, '1|Connection reset by peer', CLEAN, CLEAN], 'three-attempts',
     'dev file release file release', [], [15], ''),
    ([CLEAN, '1|Found 1 known vulnerability'], 'three-attempts', 'dev file', [], [],
     'pip-audit reported findings:'),
    ([CLEAN, '0|Name Skip Reason\\npytest local version', CLEAN], 'three-attempts',
     'dev file release', [], [],
     'pip-audit skipped a requirement it did not audit:\nName Skip Reason'),
    ([CLEAN, '0@30|file clean', '0@20|late', CLEAN, CLEAN], 'window',
     'dev file release file release', [45, 45, 15, 45, 45], [5], ''),
    ([CLEAN, '0@45|file clean', CLEAN, CLEAN], 'window', 'dev file file release', [45] * 4, [5],
     '')])
def test_the_local_version_pair_is_one_attempt(
        tmp_path, plan, retry, audited, timeouts, sleeps, refusal):
    run = run_local(tmp_path, plan, audit_retry=retry)
    names = {'dev': 'requirements-dev.txt', 'file': 'requirements-test.txt',
             'release': f'{run.runner_temp}/dependency-audit-local-version.txt'}
    assert [argv[-1] for argv in run.audits] == [names[call] for call in audited.split()]
    assert (run.returncode, run.timeouts, run.sleeps) == (bool(refusal), timeouts, sleeps)
    assert refusal in run.stderr


# The file's 44 seconds leave the release one, after which node really kills it.
@pytest.mark.parametrize('missing, status, audits, shown', [
    ('timeout', 0, 5, 'pip-audit was still running 45 seconds into the attempt; killed'),
    ('timeout|node', 1, 0, "input audit-retry 'window' needs the timeout command or Node")])
def test_window_without_the_timeout_command_uses_node_or_names_what_it_needs(
        tmp_path, monkeypatch, missing, status, audits, shown):
    monkeypatch.setattr('_action_harness._TIME_FUNCTIONS', _TIME_FUNCTIONS +
                        f'command() {{ [[ ! $2 =~ ^({missing})$ ]]; }}\n')
    run = run_local(tmp_path, [CLEAN, '0@44|x', 'hang|', CLEAN, CLEAN], audit_retry='window')
    assert (run.returncode, len(run.audits), run.timeouts) == (status, audits, []), run.stderr
    assert shown in run.stdout + run.stderr


SDIST_MANIFEST = '''PyYAML==6.0.2 \\
    --hash=sha256:aaaa
# a comment line
ruamel.yaml==0.18.6 ; python_version >= "3.9" \\
    --hash=sha256:bbbb
'''


@pytest.mark.parametrize('install_retry, retry_options', [
    ('whole-command', []), ('pip', ['--retries', '8', '--timeout', '60']), ('none', [])])
def test_sdist_wheels_are_built_and_used_by_the_matching_manifests_only(
        tmp_path, install_retry, retry_options):
    files = {'backend/requirements.txt': 'x\n', 'requirements-test.txt': 'x\n',
             'requirements-dev.txt': 'x\n', 'requirements-pyyaml.txt': SDIST_MANIFEST}
    run = _run_action(tmp_path, files, [CLEAN] * 4, (INSTALLED, '0|built'),
                      manifests='backend/requirements.txt requirements*.txt',
                      sdist_wheels='requirements-pyyaml.txt', install_retry=install_retry,
                      sdist_wheels_for='backend/requirements.txt requirements-t?st.txt')
    assert run.returncode == 0, run.stderr
    # The action joins $RUNNER_TEMP and the directory with '/' on every OS.
    wheels = f'{run.runner_temp}/dependency-audit-wheels'
    assert run.pips[1] == ['-m', 'pip', 'wheel', '--require-hashes', '--only-binary=:all:',
                           '--no-binary=PyYAML,ruamel.yaml', *retry_options,
                           '-r', 'requirements-pyyaml.txt', '-w', wheels]
    assert _audited(run) == ['backend/requirements.txt', 'requirements-dev.txt',
                             'requirements-pyyaml.txt', 'requirements-test.txt']
    with_wheels = f'PIP_FIND_LINKS={wheels} PIP_ONLY_BINARY=PyYAML,ruamel.yaml'
    without = 'PIP_FIND_LINKS=unset PIP_ONLY_BINARY=unset'
    assert run.audit_env == [with_wheels, without, without, with_wheels]


def test_the_sdist_wheel_build_precedes_every_audit_and_retries_as_the_install(tmp_path):
    files = {'pyproject.toml': PYPROJECT, 'requirements.txt': 'x\n',
             'requirements-pyyaml.txt': SDIST_MANIFEST}
    run = _run_action(tmp_path, files, [CLEAN] * 2, (INSTALLED, '1|err network down', '0|built'),
                      manifests='requirements.txt', project='true',
                      sdist_wheels='requirements-pyyaml.txt')
    assert run.returncode == 0, run.stderr
    assert [line.split(':')[0] for line in run.sequence] == [
        'python', 'python', 'python', 'pip-audit', 'pip-audit']
    assert [argv[2] for argv in run.pips] == ['install', 'wheel', 'wheel']
    assert run.sleeps == [1] and 'exit 1, retrying in 1s' in run.stderr
