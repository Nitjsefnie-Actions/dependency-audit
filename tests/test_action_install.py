"""The action's input validation and pip-audit install, run through its own run: text."""
import pytest
from _action_harness import CLEAN, INSTALLED, _run_action


@pytest.mark.parametrize('inputs, options', [
    ({'sdist_wheels_for': '*.txt'}, []), ({'only_binary': 'true'}, ['--only-binary=:all:']),
    ({'require_hashes': 'true', 'only_binary': 'true',
      'pip_audit_requirements': 'requirements/pip-audit.txt'},
     ['--require-hashes', '--only-binary=:all:'])])
def test_the_install_reads_the_pip_audit_manifest_with_the_chosen_options(
        tmp_path, inputs, options):
    manifest = inputs.get('pip_audit_requirements', 'pip-audit.txt')
    run = _run_action(tmp_path, ('requirements.txt', manifest), [CLEAN], **inputs)
    assert run.returncode == 0, run.stderr
    assert run.pips == [['-m', 'pip', 'install', *options, '-r', manifest]]
    assert run.sequence[0].startswith('python: ')
    assert run.audit_env == ['PIP_FIND_LINKS=unset PIP_ONLY_BINARY=unset']


# pip's own run time counts toward the budget: a retry whose pause ends at
# exactly 300 seconds runs, one that would end at 301 does not. Pauses double
# from 1 second, each announced, and giving up keeps pip's own status.
@pytest.mark.parametrize('plan, installs, sleeps, status', [
    (('3|err down', '3|err down', INSTALLED), 3, [1, 2], 0),
    (['3|err down'] * 12, 9, [1, 2, 4, 8, 16, 32, 64, 128], 3),
    (['3@299|err down', INSTALLED], 2, [1], 0), (['3@300|err down', INSTALLED], 1, [], 3),
    (['3@40|err down'] * 7, 6, [1, 2, 4, 8, 16], 3)])
def test_whole_command_retries_with_doubling_pauses_within_300_seconds(
        tmp_path, plan, installs, sleeps, status):
    run = _run_action(tmp_path, ('requirements.txt',), [CLEAN], plan)
    assert (run.returncode, len(run.pips), run.sleeps) == (status, installs, sleeps), run.stderr
    assert len(run.audits) == (1 if status == 0 else 0)
    assert all(f'exit 3, retrying in {pause}s\n' in run.stderr for pause in sleeps)


@pytest.mark.parametrize('install_retry, options', [
    ('pip', ['--retries', '8', '--timeout', '60']), ('none', [])])
def test_pip_and_none_install_once(tmp_path, install_retry, options):
    run = _run_action(tmp_path, ('requirements.txt',), [CLEAN], ['3|err down', INSTALLED],
                      install_retry=install_retry, only_binary='true')
    assert (run.returncode, run.sleeps, run.audits) == (3, [], [])
    assert run.pips == [['-m', 'pip', 'install', '--only-binary=:all:', *options, '-r',
                         'pip-audit.txt']]


@pytest.mark.parametrize('name, accepted', [
    ('only-binary', 'true false'), ('require-hashes', 'true false'),
    ('project', 'true false'), ('pyproject-extras', 'true false'),
    ('install-retry', 'whole-command pip none'),
    ('retry-on', 'transport-and-service transport index'),
    ('audit-retry', 'three-attempts window')])
@pytest.mark.parametrize('value', ['True', ''])
def test_an_invalid_input_fails_before_the_install(tmp_path, name, accepted, value):
    run = _run_action(tmp_path, ('requirements.txt',), [CLEAN], **{name.replace('-', '_'): value})
    assert (run.returncode, run.failed_step) == (1, 0)
    assert f'input {name} must be one of: {accepted}' in run.stderr
    assert run.pips == [] and run.audits == []


def test_a_missing_pip_audit_manifest_fails_before_the_install_naming_the_input(tmp_path):
    run = _run_action(tmp_path, ('requirements.txt',), pip_audit_requirements='none.txt')
    assert (run.returncode, run.pips, run.sleeps) == (1, [], [])
    assert 'input pip-audit-requirements names none.txt, which does not exist' in run.stderr
