"""What the action audits and how, run through its own run: text."""
from pathlib import Path

import pytest
from _action_harness import CLEAN, INSTALLED, _audited, _requirements, _run_action


# --- Manifest expansion (rule 4) and progress (rule 13). ---

@pytest.mark.parametrize('separator', [' ', '\n  '])
def test_patterns_expand_in_the_order_given_and_each_in_sorted_order(tmp_path, separator):
    files = ('b/requirements-z.txt', 'b/requirements-a.txt', 'a/req-2.txt', 'a/req-1.txt',
             'a/other.txt', 'requirements-root.txt')
    expected = ['b/requirements-a.txt', 'b/requirements-z.txt', 'a/req-1.txt', 'a/req-2.txt']
    run = _run_action(tmp_path, files, [CLEAN] * 4,
                      manifests=separator.join(('b/requirements*.txt', 'a/req-?.txt')) + '\n')
    assert run.returncode == 0, run.stderr
    assert _audited(run) == expected
    assert [line for line in run.stdout.splitlines() if line.startswith('auditing ')] == [
        f'auditing {manifest}' for manifest in expected]


def test_the_default_pattern_takes_root_requirements_manifests_only(tmp_path):
    files = ('requirements.txt', 'requirements-b.txt', 'requirements-a.txt', 'other.txt',
             'sub/requirements-c.txt', 'requirements-a.in')
    run = _run_action(tmp_path, files, [CLEAN] * 3)
    assert run.returncode == 0, run.stderr
    assert _audited(run) == ['requirements-a.txt', 'requirements-b.txt', 'requirements.txt']


def test_a_missing_literal_manifest_fails_before_any_pip_audit_call(tmp_path):
    run = _run_action(tmp_path, ('requirements.txt',), [CLEAN] * 2,
                      manifests='requirements.txt requirements-dev.txt')
    assert run.returncode == 1
    assert 'requirements-dev.txt' in run.stderr
    assert run.audits == [] and run.pips == []


def test_literals_and_globs_mix_in_the_order_given(tmp_path):
    files = ('backend/requirements.txt', 'requirements-test.txt', 'requirements-dev.txt')
    run = _run_action(tmp_path, files, [CLEAN] * 3,
                      manifests='backend/requirements.txt requirements*.txt')
    assert run.returncode == 0, run.stderr
    assert _audited(run) == ['backend/requirements.txt', 'requirements-dev.txt',
                             'requirements-test.txt']


def test_no_match_names_the_patterns_and_installs_nothing(tmp_path):
    run = _run_action(tmp_path, ('other.txt',), manifests='a/*.txt b/req-?.txt c/[ab].txt')
    assert run.returncode == 1
    assert 'a/*.txt b/req-?.txt c/[ab].txt' in run.stderr and 'nothing to audit' in run.stderr
    assert run.audits == [] and run.pips == []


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


def test_audit_options_reach_every_invocation(tmp_path):
    files = {'pyproject.toml': PYPROJECT, 'requirements-dev.txt': 'x\n',
             'requirements-test.txt': TEST_MANIFEST.format(plus='%2B')}
    run = _run_action(tmp_path, files, [CLEAN] * 5, manifests='requirements-dev.txt',
                      audit_options='--disable-pip\n --require-hashes', project='true',
                      pyproject_extras='true', local_version_manifest='requirements-test.txt')
    assert run.returncode == 0, run.stderr
    assert len(run.audits) == 5
    for argv in run.audits:
        assert argv[:4] == ['--progress-spinner', 'off', '--disable-pip', '--require-hashes']


def test_project_is_audited_first(tmp_path):
    run = _run_action(tmp_path, {'pyproject.toml': PYPROJECT, 'requirements.txt': 'x\n'},
                      [CLEAN] * 2, project='true')
    assert run.returncode == 0, run.stderr
    assert run.audits == [['--progress-spinner', 'off', '.'],
                          ['--progress-spinner', 'off', '--requirement', 'requirements.txt']]
    assert run.stdout.index('auditing the project (pyproject.toml)') \
        < run.stdout.index('auditing requirements.txt')


def test_pyproject_extras_are_audited_after_the_project_and_before_the_manifests(tmp_path):
    run = _run_action(tmp_path, {'pyproject.toml': PYPROJECT, 'requirements.txt': 'x\n'},
                      [CLEAN] * 3, project='true', pyproject_extras='true')
    assert run.returncode == 0, run.stderr
    extras = _requirements(run.audits[1])[0]
    assert extras == f'{run.runner_temp}/dependency-audit-extras.txt'
    assert Path(extras).read_text(encoding='utf-8').splitlines() == [
        'requests>=2.32', 'rich', 'sphinx==8.1.3']
    assert _audited(run) == ['.', extras, 'requirements.txt']
    assert 'requests>=2.32\nrich\nsphinx==8.1.3\n' in run.stdout


@pytest.mark.parametrize('pyproject', ['[project]\nname = "example"\n',
                                       '[project.optional-dependencies]\n'])
def test_a_pyproject_with_no_extras_fails(tmp_path, pyproject):
    run = _run_action(tmp_path, {'pyproject.toml': pyproject, 'requirements.txt': 'x\n'},
                      [CLEAN] * 2, pyproject_extras='true')
    assert run.returncode == 1
    assert 'pyproject.toml declares no extras' in run.stderr
    assert run.audits == []


@pytest.mark.parametrize('plus', ['%2B', '+'])
def test_a_local_version_manifest_is_audited_with_its_public_release_on_osv(tmp_path, plus):
    files = {'requirements-dev.txt': 'x\n',
             'requirements-test.txt': TEST_MANIFEST.format(plus=plus)}
    run = _run_action(tmp_path, files, [CLEAN, '0|osv: file clean', '0|osv: release clean'],
                      manifests='requirements-dev.txt',
                      local_version_manifest='requirements-test.txt')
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
    run = _run_action(tmp_path, {'requirements-dev.txt': 'x\n', 'requirements-test.txt': manifest},
                      [CLEAN] * 3, manifests='requirements-dev.txt',
                      local_version_manifest='requirements-test.txt')
    assert run.returncode == 1
    assert 'requirements-test.txt does not pin exactly one local-version wheel' in run.stderr
    assert run.audits == []


def test_a_clean_local_version_run_that_skipped_a_requirement_fails(tmp_path):
    files = {'requirements-dev.txt': 'x\n', 'requirements-test.txt': TEST_MANIFEST.format(plus='+')}
    run = _run_action(tmp_path, files,
                      [CLEAN, '0|Name Skip Reason\\npytest local version', CLEAN],
                      manifests='requirements-dev.txt',
                      local_version_manifest='requirements-test.txt')
    assert run.returncode == 1
    assert 'pip-audit skipped a requirement it did not audit:\nName Skip Reason' in run.stderr


def test_the_local_version_pair_is_one_attempt(tmp_path):
    files = {'requirements-dev.txt': 'x\n', 'requirements-test.txt': TEST_MANIFEST.format(plus='+')}
    run = _run_action(tmp_path, files,
                      [CLEAN, CLEAN, '1|Connection reset by peer', CLEAN, CLEAN],
                      manifests='requirements-dev.txt',
                      local_version_manifest='requirements-test.txt')
    assert run.returncode == 0, run.stderr
    assert [argv[-1] for argv in run.audits[1:]] == [
        'requirements-test.txt', _requirements(run.audits[2])[0]] * 2
    assert run.sleeps == [15]


def test_the_local_version_release_is_audited_only_after_the_file_passes(tmp_path):
    files = {'requirements-dev.txt': 'x\n', 'requirements-test.txt': TEST_MANIFEST.format(plus='+')}
    run = _run_action(tmp_path, files, [CLEAN, '1|Found 1 known vulnerability'],
                      manifests='requirements-dev.txt',
                      local_version_manifest='requirements-test.txt')
    assert run.returncode == 1
    assert len(run.audits) == 2 and 'pip-audit reported findings:' in run.stderr


def test_window_kills_the_local_version_pair_at_45_seconds_in_total(tmp_path):
    files = {'requirements-dev.txt': 'x\n', 'requirements-test.txt': TEST_MANIFEST.format(plus='+')}
    run = _run_action(tmp_path, files, [CLEAN, '0@30|file clean', '0@20|late', CLEAN, CLEAN],
                      manifests='requirements-dev.txt', audit_retry='window',
                      local_version_manifest='requirements-test.txt')
    assert run.returncode == 0, run.stderr
    assert run.timeouts == [45, 45, 15, 45, 45] and run.sleeps == [5]


def test_window_skips_the_second_call_of_a_pair_with_no_time_left(tmp_path):
    files = {'requirements-dev.txt': 'x\n', 'requirements-test.txt': TEST_MANIFEST.format(plus='+')}
    run = _run_action(tmp_path, files, [CLEAN, '0@45|file clean', CLEAN, CLEAN],
                      manifests='requirements-dev.txt', audit_retry='window',
                      local_version_manifest='requirements-test.txt')
    assert run.returncode == 0, run.stderr
    assert run.timeouts == [45, 45, 45, 45] and run.sleeps == [5]
    assert len(run.audits) == 4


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


def test_no_sdist_wheels_builds_nothing_and_sets_no_pip_environment(tmp_path):
    run = _run_action(tmp_path, ('requirements.txt',), [CLEAN],
                      sdist_wheels_for='requirements.txt')
    assert run.returncode == 0, run.stderr
    assert len(run.pips) == 1
    assert run.audit_env == ['PIP_FIND_LINKS=unset PIP_ONLY_BINARY=unset']


def test_empty_ignore_vulns_adds_no_ignore_vuln(tmp_path):
    run = _run_action(tmp_path, ('requirements-a.txt', 'requirements-b.txt'), [CLEAN] * 2)
    assert run.returncode == 0, run.stderr
    assert all('--ignore-vuln' not in argv for argv in run.audits)


def test_ignore_vulns_reach_every_invocation_in_order_without_their_comments(tmp_path):
    files = {'pyproject.toml': PYPROJECT, 'requirements-dev.txt': 'x\n',
             'requirements-test.txt': TEST_MANIFEST.format(plus='+')}
    run = _run_action(tmp_path, files, [CLEAN] * 4, manifests='requirements-dev.txt',
                      project='true', local_version_manifest='requirements-test.txt',
                      ignore_vulns='PYSEC-2024-1  # no fixed release; clears when 2.1 ships\n'
                                   '# a whole-line comment\n  GHSA-aaaa-bbbb-cccc\n')
    assert run.returncode == 0, run.stderr
    assert len(run.audits) == 4
    for argv in run.audits:
        assert argv.count('--ignore-vuln') == 2
        assert argv[-4:] == ['--ignore-vuln', 'PYSEC-2024-1', '--ignore-vuln',
                             'GHSA-aaaa-bbbb-cccc']
