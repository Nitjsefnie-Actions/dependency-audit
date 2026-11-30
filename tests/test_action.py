"""The composite action's own run: text, executed.

Each case runs the run: steps of action.yml in order, under bash as a
composite step runs them, with fakes only at the external boundary: pip-audit
(PyPI and the advisory services) and python (pip's network side) as one PATH
stub, and sleep, date and timeout (time) as BASH_ENV shell functions sharing a
fake clock, because a Git Bash PATH stub for sleep never intercepts and the
real sleep would run the backoff. Everything between them is the script text
parsed out of action.yml, never retyped.
"""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
ACTION = yaml.safe_load((ROOT / 'action.yml').read_text(encoding='utf-8'))

# One double for both executables, told apart by the name it runs under. A
# modelled call appends "$*" to its tool's log and to the shared sequence log,
# then replays the call-th "status|payload" line of its tool's plan: status
# "N@S" runs S seconds of fake time (counted only under the timeout fake), and
# "hang" runs until a timeout kills it. A payload prefixed "err " goes to
# stderr; "\n" in a payload is a line break. Anything else fails.
_STUB = r"""#!/usr/bin/env bash
set -e
case ${0##*/} in
  python)
    if [ "$#" -eq 2 ] && [ "$1" = -I ] && [ "$2" = - ]; then
      exec "$REAL_PYTHON" -I -
    fi
    case "$1 $2 $3" in
      '-m pip install' | '-m pip wheel') ;;
      *)
        echo "python stub: unmodelled call: $*" >&2
        exit 97
        ;;
    esac
    tool=PIP
    ;;
  pip-audit)
    previous=
    for argument in "$@"; do
      if [ "$previous" = --requirement ] || [ "$previous" = -r ]; then
        if [ ! -f "$argument" ]; then
          echo "pip-audit stub: no requirements file $argument" >&2
          exit 98
        fi
      fi
      previous=$argument
    done
    printf '%s\n' "PIP_FIND_LINKS=${PIP_FIND_LINKS-unset} PIP_ONLY_BINARY=${PIP_ONLY_BINARY-unset}" \
      >> "$PIP_AUDIT_ENV_LOG"
    tool=PIP_AUDIT
    ;;
  *)
    echo "stub: unmodelled tool ${0##*/}" >&2
    exit 97
    ;;
esac
log=${tool}_LOG
count=${tool}_COUNT
plan=${tool}_PLAN
printf '%s\n' "$*" >> "${!log}"
printf '%s\n' "${0##*/}: $*" >> "$SEQUENCE_LOG"
index=0
if [ -f "${!count}" ]; then
  index=$(cat "${!count}")
fi
index=$((index + 1))
printf '%s\n' "$index" > "${!count}"
line=$(sed -n "${index}p" "${!plan}")
if [ -z "$line" ]; then
  echo "stub: the ${0##*/} plan has no call ${index}" >&2
  exit 99
fi
status=${line%%|*}
payload=${line#*|}
duration=0
case $status in
  hang)
    if [ "${FAKE_TIMEOUT_LIMIT:-0}" -eq 0 ]; then
      echo "stub: a hanging call with no timeout never ends" >&2
      exit 96
    fi
    duration=999999
    status=0
    ;;
  *@*)
    duration=${status#*@}
    status=${status%@*}
    ;;
esac
printf '%s\n' "$duration" > "$CALL_DURATION"
case $payload in
  'err '*)
    printf '%b\n' "${payload#err }" >&2
    ;;
  *)
    printf '%b\n' "$payload"
    ;;
esac
exit "$status"
"""

# Time: sleep logs and advances the fake clock, date reads it, and timeout
# runs its command for the duration the stub reported, killing it (status
# 124) at the limit; as in GNU timeout, a limit of 0 never kills.
_TIME_FUNCTIONS = r"""_fake_clock_advance() {
  printf '%s\n' "$(( $(cat "$FAKE_CLOCK") + $1 ))" > "$FAKE_CLOCK"
}
sleep() {
  printf '%s\n' "$@" >> "$SLEEP_LOG"
  _fake_clock_advance "$1"
}
date() {
  if [ "$#" -ne 1 ] || [ "$1" != +%s ]; then
    echo "date fake: unmodelled call: $*" >&2
    return 97
  fi
  cat "$FAKE_CLOCK"
}
timeout() {
  local limit=$1 fake_status=0 duration=0
  shift
  case $limit in
    '' | *[!0-9]*)
      echo "timeout fake: unmodelled duration: $limit" >&2
      return 125
      ;;
  esac
  printf '%s\n' "$limit" >> "$TIMEOUT_LOG"
  rm -f "$CALL_DURATION"
  FAKE_TIMEOUT_LIMIT=$limit "$@" || fake_status=$?
  if [ -f "$CALL_DURATION" ]; then
    duration=$(cat "$CALL_DURATION")
  fi
  if [ "$limit" -gt 0 ] && [ "$duration" -gt "$limit" ]; then
    _fake_clock_advance "$limit"
    return 124
  fi
  _fake_clock_advance "$duration"
  return "$fake_status"
}
"""

CLEAN = '0|No known vulnerabilities found'
INSTALLED = '0|Successfully installed pip-audit'


def _action_bash(*, windows=None, environment=None):
    environment = os.environ if environment is None else environment
    windows = os.name == 'nt' if windows is None else windows
    path = environment.get('PATH', '')
    if not windows:
        bash = shutil.which('bash', path=path)
        if bash is None:
            raise RuntimeError('Bash was not found on PATH for action tests')
        return bash

    # Actions uses Git for Windows for `shell: bash`. A plain Windows PATH
    # lookup can instead select System32's WSL shim, which is a different shell.
    roots = []
    git = shutil.which('git.exe', path=path)
    if git is not None:
        directory = Path(git).resolve().parent
        if directory.name.casefold() in ('cmd', 'bin'):
            root = directory.parent
            if root.name.casefold() in ('mingw32', 'mingw64'):
                root = root.parent
            roots.append(root)
    for key in ('ProgramFiles', 'ProgramW6432', 'ProgramFiles(x86)'):
        if environment.get(key):
            roots.append(Path(environment[key]) / 'Git')
    if environment.get('LOCALAPPDATA'):
        roots.append(Path(environment['LOCALAPPDATA']) / 'Programs' / 'Git')
    for root in roots:
        for relative in ('bin/bash.exe', 'usr/bin/bash.exe'):
            bash = root / relative
            if bash.is_file():
                return str(bash)
    raise RuntimeError('Git for Windows Bash was not found; '
                       'install Git for Windows for action tests')


def _expression(value, inputs):
    match = re.fullmatch(r'\$\{\{ inputs\.([a-z-]+) \}\}', value)
    assert match, f'the harness models only input expressions, not {value!r}'
    return inputs[match.group(1)]


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding='utf-8', newline='\n')


def _run_action(tmp_path, files=(), audit_plan=(), pip_plan=(INSTALLED,), **inputs):
    """Run every run: step of action.yml in order, stopping at a failed one.

    ``files`` maps workspace paths to their text, or names stand-in files.
    ``inputs`` are action inputs by their Python names; the rest keep their
    action.yml defaults.
    """
    workspace = tmp_path / 'workspace'
    workspace.mkdir()
    if not isinstance(files, dict):
        files = {name: f'# stand-in for {name}\n' for name in files}
    for name, text in files.items():
        _write(workspace / name, text)
    stubs = tmp_path / 'stubs'
    for tool in ('pip-audit', 'python'):
        _write(stubs / tool, _STUB)
        (stubs / tool).chmod(0o755)
    _write(tmp_path / 'bash-env.bash', _TIME_FUNCTIONS)
    _write(tmp_path / 'audit-plan.txt', ''.join(f'{line}\n' for line in audit_plan))
    _write(tmp_path / 'pip-plan.txt', ''.join(f'{line}\n' for line in pip_plan))
    _write(tmp_path / 'clock', '1000000\n')
    runner_temp = tmp_path / 'runner-temp'
    runner_temp.mkdir()
    logs = {name: tmp_path / f'{name}.log'
            for name in ('audit', 'audit-env', 'pip', 'sequence', 'sleep', 'timeout')}

    values = {name: spec['default'] for name, spec in ACTION['inputs'].items()}
    for name, value in inputs.items():
        assert name.replace('_', '-') in values, name
        values[name.replace('_', '-')] = value
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith('PIP_')}
    environment.update(
        PATH=os.pathsep.join((str(stubs), environment['PATH'])),
        BASH_ENV=str(tmp_path / 'bash-env.bash'),
        GITHUB_WORKSPACE=str(workspace),
        RUNNER_TEMP=str(runner_temp),
        REAL_PYTHON=Path(sys.executable).as_posix(),
        FAKE_CLOCK=str(tmp_path / 'clock'),
        CALL_DURATION=str(tmp_path / 'call-duration'),
        PIP_AUDIT_PLAN=str(tmp_path / 'audit-plan.txt'),
        PIP_AUDIT_COUNT=str(tmp_path / 'audit.count'),
        PIP_AUDIT_LOG=str(logs['audit']),
        PIP_AUDIT_ENV_LOG=str(logs['audit-env']),
        PIP_PLAN=str(tmp_path / 'pip-plan.txt'),
        PIP_COUNT=str(tmp_path / 'pip.count'),
        PIP_LOG=str(logs['pip']),
        SEQUENCE_LOG=str(logs['sequence']),
        SLEEP_LOG=str(logs['sleep']),
        TIMEOUT_LOG=str(logs['timeout']))

    stdout, stderr, returncode, failed_step = '', '', 0, None
    for index, step in enumerate(ACTION['runs']['steps']):
        if 'uses' in step:
            continue
        assert step['shell'] == 'bash', step['name']
        assert step['working-directory'] == '${{ github.workspace }}', step['name']
        script = tmp_path / f'step-{index}.sh'
        _write(script, step['run'])
        step_environment = dict(environment)
        step_environment.update({key: _expression(value, values)
                                 for key, value in step.get('env', {}).items()})
        # A composite step's `shell: bash` is bash --noprofile --norc -eo pipefail {0}.
        result = subprocess.run(
            [_action_bash(), '--noprofile', '--norc', '-eo', 'pipefail', str(script)],
            cwd=workspace, env=step_environment, capture_output=True, text=True,
            timeout=120)
        stdout += result.stdout
        stderr += result.stderr
        if result.returncode != 0:
            returncode, failed_step = result.returncode, index
            break

    def lines(path):
        return path.read_text(encoding='utf-8').splitlines() if path.exists() else []

    run = SimpleNamespace(
        returncode=returncode, stdout=stdout, stderr=stderr, failed_step=failed_step,
        workspace=workspace, runner_temp=runner_temp,
        audits=[line.split() for line in lines(logs['audit'])],
        audit_env=lines(logs['audit-env']),
        pips=[line.split() for line in lines(logs['pip'])],
        sequence=lines(logs['sequence']),
        sleeps=[int(line) for line in lines(logs['sleep'])],
        timeouts=[int(line) for line in lines(logs['timeout'])])
    for argv in run.pips:
        assert not (argv[2] == 'install' and {'-U', '--upgrade'} & set(argv)
                    and 'pip' in argv), f'a call upgrades pip: {argv}'
    return run


def _run_audit_step(tmp_path, plan, manifests=(), **inputs):
    """pr-gate's harness shape: the run, its pip-audit calls and its sleeps."""
    run = _run_action(tmp_path, manifests, plan, **inputs)
    return run, [' '.join(argv) for argv in run.audits], [str(s) for s in run.sleeps]


def _requirements(argv):
    return [argv[index + 1] for index, token in enumerate(argv) if token == '--requirement']


def _audited_manifests(calls):
    audited = []
    for call in calls:
        requirements = _requirements(call.split())
        assert len(requirements) == 1, calls
        audited.append(requirements[0])
    return audited


def _audited(run):
    return [_requirements(argv)[0] if _requirements(argv) else argv[-1] for argv in run.audits]


# --- The first table's cases, moved over from pr-gate's audit.yml tests. ---

def test_audit_step_runs_one_invocation_per_staged_manifest(tmp_path):
    manifests = ('requirements-pip-audit.txt', 'requirements-test.txt',
                 'requirements-zizmor.txt')
    result, calls, sleeps = _run_audit_step(
        tmp_path, ['0|No vulnerabilities found'] * len(manifests), manifests)
    assert result.returncode == 0, (result.stdout, result.stderr)
    assert len(calls) == len(manifests), calls
    for call in calls:
        argv = call.split()
        assert argv[argv.index('--progress-spinner') + 1] == 'off'
    assert sorted(_audited_manifests(calls)) == sorted(manifests), calls
    assert 'No vulnerabilities found' in result.stdout
    assert sleeps == []


def test_audit_step_reports_findings_immediately_without_a_retry(tmp_path):
    result, calls, sleeps = _run_audit_step(
        tmp_path, ['1|Found 2 vulnerabilities'],
        ('requirements-a-findings.txt', 'requirements-b-clean.txt'))
    assert result.returncode == 1
    assert 'pip-audit reported findings:\nFound 2 vulnerabilities' in result.stderr
    # Glob order puts requirements-a-findings.txt first; a finding there must
    # end the step before any later manifest is audited.
    assert len(calls) == 1, calls
    assert '--requirement requirements-a-findings.txt' in calls[0], calls
    assert sleeps == []


def test_audit_step_retries_a_reset_connection_then_succeeds(tmp_path):
    failing = 'requirements-a-retry.txt'
    clean = 'requirements-b-clean.txt'
    result, calls, sleeps = _run_audit_step(
        tmp_path, ['1|err Connection reset by peer', '0|No vulnerabilities found',
                   '0|No vulnerabilities found'],
        (failing, clean))
    assert result.returncode == 0
    # The failed attempt's diagnostic reaches this stdout only if the step
    # captured stderr with stdout AND the retry arm printed the capture back.
    assert 'attempt 1: transport/service failure, retrying\nConnection reset by peer' \
        in result.stdout, result.stdout
    # The retry re-runs ONLY the failing manifest, in place: the clean
    # manifest is audited once, after the failing manifest resolves.
    assert _audited_manifests(calls) == [failing, failing, clean], calls
    assert sleeps == ['15'], sleeps


def test_audit_step_retries_a_503_service_unavailable(tmp_path):
    result, calls, sleeps = _run_audit_step(
        tmp_path, ['1|503 Service Unavailable', '0|No vulnerabilities found'],
        ('requirements-test.txt',))
    assert result.returncode == 0
    assert _audited_manifests(calls) == ['requirements-test.txt'] * 2, calls
    assert sleeps == ['15'], sleeps


def test_audit_step_retries_a_429_too_many_requests(tmp_path):
    result, calls, sleeps = _run_audit_step(
        tmp_path, ['1|429 Too Many Requests', '0|No vulnerabilities found'],
        ('requirements-test.txt',))
    assert result.returncode == 0
    assert _audited_manifests(calls) == ['requirements-test.txt'] * 2, calls
    assert sleeps == ['15'], sleeps


def test_audit_step_retries_a_pip_audit_service_error(tmp_path):
    result, calls, sleeps = _run_audit_step(
        tmp_path, ['1|pip_audit._service.interface.ServiceError: '
                   'the vulnerability service is unavailable',
                   '0|No vulnerabilities found'],
        ('requirements-test.txt',))
    assert result.returncode == 0
    assert _audited_manifests(calls) == ['requirements-test.txt'] * 2, calls
    assert sleeps == ['15'], sleeps


def test_audit_step_exits_immediately_on_a_non_retryable_4xx(tmp_path):
    result, calls, sleeps = _run_audit_step(
        tmp_path, ['1|404 Client Error: Not Found for url: '
                   'https://pypi.org/simple/pip-audit/'],
        ('requirements-test.txt',))
    assert result.returncode == 1
    assert 'pip-audit failed with a non-retryable 4xx client error:\n404' in result.stderr
    assert _audited_manifests(calls) == ['requirements-test.txt'], calls
    assert sleeps == []


def test_audit_step_exhausts_three_attempts_on_a_transport_failure(tmp_path):
    manifest = 'requirements-test.txt'
    result, calls, sleeps = _run_audit_step(
        tmp_path, [f'1|Connection reset by peer {n}' for n in (1, 2, 3)], (manifest,))
    assert result.returncode == 1
    assert ('pip-audit exhausted 3 attempts on requirements-test.txt after a '
            'transport/service failure:\nConnection reset by peer 3\n') in result.stderr
    # Each attempt's capture starts empty: the exhaustion prints only the last.
    assert 'peer 1' not in result.stderr
    assert _audited_manifests(calls) == [manifest] * 3, calls
    assert sleeps == ['15', '30', '45'], sleeps


def test_audit_step_fails_loud_when_the_glob_matches_no_manifest(tmp_path):
    result, calls, sleeps = _run_audit_step(tmp_path, [])
    assert result.returncode != 0
    assert 'requirements*.txt' in result.stderr and 'nothing to audit' in result.stderr
    assert calls == [] and sleeps == []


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


# --- Retry classes (rule 9). ---

@pytest.mark.parametrize('output', ['Connection reset by peer', 'Read timed out.',
                                    'Temporary failure in name resolution'])
def test_transport_retries_a_transport_failure(tmp_path, output):
    run = _run_action(tmp_path, ('requirements.txt',), [f'1|{output}', CLEAN],
                      retry_on='transport')
    assert run.returncode == 0, run.stderr
    assert (len(run.audits), run.sleeps) == (2, [15])


@pytest.mark.parametrize('output', ['503 Service Unavailable', '429 Too Many Requests',
                                    '404 Client Error: Not Found',
                                    'pip_audit._service.interface.ServiceError: down'])
def test_transport_reports_every_other_failure_as_findings(tmp_path, output):
    run = _run_action(tmp_path, ('requirements.txt',), [f'1|{output}', CLEAN],
                      retry_on='transport')
    assert run.returncode == 1
    assert f'pip-audit reported findings:\n{output}' in run.stderr
    assert (len(run.audits), run.sleeps) == (1, [])


@pytest.mark.parametrize('output', [
    "WARNING: failed to upgrade 'pip' in the virtual environment",
    '429 Client Error: Too Many Requests', 'HTTPSConnectionPool: (connect timeout=15)',
    '502 Bad Gateway', 'SSLError(bad handshake)'])
def test_index_retries_its_pattern(tmp_path, output):
    run = _run_action(tmp_path, ('requirements.txt',), [f'1|{output}', CLEAN],
                      retry_on='index')
    assert run.returncode == 0, run.stderr
    assert (len(run.audits), run.sleeps) == (2, [15])


def test_index_fails_at_once_on_a_4xx_line_whatever_another_line_says(tmp_path):
    run = _run_action(tmp_path, ('requirements.txt',),
                      ['1|403 Client Error: Forbidden\\n429 Too Many Requests', CLEAN],
                      retry_on='index')
    assert run.returncode == 1
    assert 'pip-audit failed with a non-retryable 4xx client error:\n403' in run.stderr
    assert (len(run.audits), run.sleeps) == (1, [])


@pytest.mark.parametrize('output', ['pip_audit._service.interface.ServiceError: down',
                                    '404 client error: lower case is no 4xx line'])
def test_index_reports_what_its_pattern_misses_as_findings(tmp_path, output):
    run = _run_action(tmp_path, ('requirements.txt',), [f'1|{output}', CLEAN],
                      retry_on='index')
    assert run.returncode == 1
    assert f'pip-audit reported findings:\n{output}' in run.stderr
    assert (len(run.audits), run.sleeps) == (1, [])


@pytest.mark.parametrize('output', [
    'Could not connect to PyPI\'s vulnerability feed', 'requests.exceptions.SSLError: x',
    '500 Server Error: oops', '504 Gateway Timeout', '429 Client Error: slow down',
    'ServiceError: no answer', 'Connection aborted.', 'connection error'])
def test_transport_and_service_retries_each_of_its_patterns(tmp_path, output):
    run = _run_action(tmp_path, ('requirements.txt',), [f'1|{output}', CLEAN])
    assert run.returncode == 0, run.stderr
    assert (len(run.audits), run.sleeps) == (2, [15])


def test_a_retry_prints_the_last_five_lines_of_the_output(tmp_path):
    output = '\\n'.join([f'line {n}' for n in range(1, 7)] + ['Connection reset by peer'])
    run = _run_action(tmp_path, ('requirements.txt',), [f'1|{output}', CLEAN])
    assert run.returncode == 0, run.stderr
    assert 'retrying\nline 3\nline 4\nline 5\nline 6\nConnection reset by peer\n' in run.stdout
    assert 'line 2' not in run.stdout


# --- The window schedule (rule 10). ---

def test_window_kills_an_attempt_at_45_seconds_and_retries_it(tmp_path):
    run = _run_action(tmp_path, ('requirements.txt',), ['hang|partial output', CLEAN],
                      audit_retry='window')
    assert run.returncode == 0, run.stderr
    assert run.timeouts == [45, 45] and run.sleeps == [5]
    assert 'attempt 1: transport/service failure, retrying' in run.stdout


def test_window_counts_killed_attempts_toward_its_75_seconds(tmp_path):
    run = _run_action(tmp_path, ('requirements.txt',), ['hang|', 'hang|', CLEAN],
                      audit_retry='window')
    assert run.returncode == 1
    assert 'pip-audit exhausted 2 attempts on requirements.txt' in run.stderr
    assert (len(run.audits), run.sleeps) == (2, [5])


def test_window_pauses_5_10_20_40_and_ends_at_75_seconds(tmp_path):
    run = _run_action(tmp_path, ('requirements.txt',), ['1|Connection reset by peer'] * 6,
                      audit_retry='window')
    assert run.returncode == 1
    assert 'pip-audit exhausted 5 attempts on requirements.txt after a ' \
        'transport/service failure:' in run.stderr
    assert (len(run.audits), run.sleeps) == (5, [5, 10, 20, 40])


def test_window_measures_from_the_first_attempt(tmp_path):
    run = _run_action(tmp_path, ('requirements.txt',), ['1@31|Connection reset by peer'] * 3,
                      audit_retry='window')
    assert run.returncode == 1
    assert (len(run.audits), run.sleeps) == (2, [5])


def test_window_reports_a_finding_at_once(tmp_path):
    run = _run_action(tmp_path, ('requirements.txt',), ['1|Found 1 known vulnerability'],
                      audit_retry='window')
    assert run.returncode == 1
    assert 'pip-audit reported findings:' in run.stderr
    assert (len(run.audits), run.sleeps) == (1, [])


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
    assert Path(extras).parent == run.runner_temp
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
    files = {'requirements-dev.txt': 'x\n', 'requirements-test.txt': TEST_MANIFEST.format(plus=plus)}
    run = _run_action(tmp_path, files, [CLEAN, '0|osv: file clean', '0|osv: release clean'],
                      manifests='requirements-dev.txt',
                      local_version_manifest='requirements-test.txt')
    assert run.returncode == 0, run.stderr
    derived = _requirements(run.audits[2])[0]
    assert Path(derived).parent == run.runner_temp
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


@pytest.mark.parametrize('install_retry, retry_options', [('whole-command', []),
                                                           ('pip', ['--retries', '8', '--timeout', '60']),
                                                           ('none', [])])
def test_sdist_wheels_are_built_and_used_by_the_matching_manifests_only(
        tmp_path, install_retry, retry_options):
    files = {'backend/requirements.txt': 'x\n', 'requirements-test.txt': 'x\n',
             'requirements-dev.txt': 'x\n', 'requirements-pyyaml.txt': SDIST_MANIFEST}
    run = _run_action(tmp_path, files, [CLEAN] * 4, (INSTALLED, '0|built'),
                      manifests='backend/requirements.txt requirements*.txt',
                      sdist_wheels='requirements-pyyaml.txt', install_retry=install_retry,
                      sdist_wheels_for='backend/requirements.txt requirements-t?st.txt')
    assert run.returncode == 0, run.stderr
    wheels = str(run.runner_temp / 'dependency-audit-wheels')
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


# --- The install (rules 1 to 3). ---

@pytest.mark.parametrize('inputs, options', [
    ({}, []),
    ({'only_binary': 'true'}, ['--only-binary=:all:']),
    ({'require_hashes': 'true'}, ['--require-hashes']),
    ({'require_hashes': 'true', 'only_binary': 'true',
      'pip_audit_requirements': 'requirements/pip-audit.txt'},
     ['--require-hashes', '--only-binary=:all:'])])
def test_the_install_reads_the_pip_audit_manifest_with_the_chosen_options(tmp_path, inputs, options):
    run = _run_action(tmp_path, ('requirements.txt',), [CLEAN], **inputs)
    assert run.returncode == 0, run.stderr
    manifest = inputs.get('pip_audit_requirements', 'requirements-pip-audit.txt')
    assert run.pips == [['-m', 'pip', 'install', *options, '-r', manifest]]
    assert run.sequence[0].startswith('python: ')


def test_whole_command_retries_a_failed_install_with_doubling_pauses(tmp_path):
    run = _run_action(tmp_path, ('requirements.txt',), [CLEAN], ('3|err down', '3|err down', INSTALLED))
    assert run.returncode == 0, run.stderr
    assert (len(run.pips), run.sleeps) == (3, [1, 2])
    assert 'exit 3, retrying in 1s\n' in run.stderr and 'exit 3, retrying in 2s\n' in run.stderr


def test_whole_command_gives_up_with_pips_status_at_the_300_second_budget(tmp_path):
    run = _run_action(tmp_path, ('requirements.txt',), [CLEAN], ['3|err down'] * 12)
    assert run.returncode == 3
    assert (len(run.pips), run.sleeps) == (9, [1, 2, 4, 8, 16, 32, 64, 128])
    assert run.audits == []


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
