"""The action's input validation and pip-audit install, run through its own run: text."""
import pytest
from _action_harness import CLEAN, INSTALLED, _run_action


# --- The install (rules 1 to 3). ---

@pytest.mark.parametrize('inputs, options', [
    ({}, []),
    ({'only_binary': 'true'}, ['--only-binary=:all:']),
    ({'require_hashes': 'true'}, ['--require-hashes']),
    ({'require_hashes': 'true', 'only_binary': 'true',
      'pip_audit_requirements': 'requirements/pip-audit.txt'},
     ['--require-hashes', '--only-binary=:all:'])])
def test_the_install_reads_the_pip_audit_manifest_with_the_chosen_options(
        tmp_path, inputs, options):
    run = _run_action(tmp_path, ('requirements.txt',), [CLEAN], **inputs)
    assert run.returncode == 0, run.stderr
    manifest = inputs.get('pip_audit_requirements', 'requirements-pip-audit.txt')
    assert run.pips == [['-m', 'pip', 'install', *options, '-r', manifest]]
    assert run.sequence[0].startswith('python: ')


def test_whole_command_retries_a_failed_install_with_doubling_pauses(tmp_path):
    run = _run_action(tmp_path, ('requirements.txt',), [CLEAN],
                      ('3|err down', '3|err down', INSTALLED))
    assert run.returncode == 0, run.stderr
    assert (len(run.pips), run.sleeps) == (3, [1, 2])
    assert 'exit 3, retrying in 1s\n' in run.stderr and 'exit 3, retrying in 2s\n' in run.stderr


def test_whole_command_gives_up_with_pips_status_at_the_300_second_budget(tmp_path):
    run = _run_action(tmp_path, ('requirements.txt',), [CLEAN], ['3|err down'] * 12)
    assert run.returncode == 3
    assert (len(run.pips), run.sleeps) == (9, [1, 2, 4, 8, 16, 32, 64, 128])
    assert run.audits == []


# pip's own run time counts toward the budget: a retry whose pause ends at
# exactly 300 seconds runs, one that would end at 301 does not.
@pytest.mark.parametrize('plan, installs, sleeps, status', [
    (['3@299|err down', INSTALLED], 2, [1], 0),
    (['3@300|err down', INSTALLED], 1, [], 3),
    (['3@40|err down'] * 7, 6, [1, 2, 4, 8, 16], 3)])
def test_whole_command_counts_pips_run_time_toward_the_budget(
        tmp_path, plan, installs, sleeps, status):
    run = _run_action(tmp_path, ('requirements.txt',), [CLEAN], plan)
    assert run.returncode == status, run.stderr
    assert (len(run.pips), run.sleeps) == (installs, sleeps)
    assert len(run.audits) == (1 if status == 0 else 0)


@pytest.mark.parametrize('install_retry, options', [
    ('pip', ['--retries', '8', '--timeout', '60']), ('none', [])])
def test_pip_and_none_install_once(tmp_path, install_retry, options):
    run = _run_action(tmp_path, ('requirements.txt',), [CLEAN], ['3|err down', INSTALLED],
                      install_retry=install_retry, only_binary='true')
    assert run.returncode == 3
    assert run.pips == [['-m', 'pip', 'install', '--only-binary=:all:', *options,
                         '-r', 'requirements-pip-audit.txt']]
    assert run.sleeps == [] and run.audits == []


@pytest.mark.parametrize('name, accepted', [
    ('only-binary', 'true false'), ('require-hashes', 'true false'),
    ('project', 'true false'), ('pyproject-extras', 'true false'),
    ('install-retry', 'whole-command pip none'),
    ('retry-on', 'transport-and-service transport index'),
    ('audit-retry', 'three-attempts window')])
@pytest.mark.parametrize('value', ['True', ''])
def test_an_invalid_input_fails_before_the_install(tmp_path, name, accepted, value):
    run = _run_action(tmp_path, ('requirements.txt',), [CLEAN], **{name.replace('-', '_'): value})
    assert run.returncode == 1
    assert run.failed_step == 0
    assert f'input {name} must be one of: {accepted}' in run.stderr
    assert run.pips == [] and run.audits == []
