"""The harness that runs the composite action's own run: text.

_run_action runs the run: steps of action.yml in order, under bash as a
composite step runs them, with fakes only at the external boundary: pip-audit
(PyPI and the advisory services) and python (pip's network side) as one PATH
stub, and sleep, date and timeout (time) as BASH_ENV shell functions sharing a
fake clock, because a Git Bash PATH stub for sleep never intercepts and the
real sleep would run the backoff. Everything between them is the script text
parsed out of action.yml, or the tracked script it names, never retyped.
"""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import yaml

ROOT = Path(__file__).resolve().parents[1]
ACTION = yaml.safe_load((ROOT / 'action.yml').read_text(encoding='utf-8'))

# One double for both executables, told apart by the name it runs under. A
# modelled call appends "$*" to its tool's log and to the shared sequence log,
# then replays the call-th "status|payload" line of its tool's plan: status
# "N@S" runs S seconds of fake time (the timeout fake counts it when it wraps
# the call), and "hang" runs until a timeout kills it. A payload prefixed "err " goes to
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
    printf 'PIP_FIND_LINKS=%s PIP_ONLY_BINARY=%s\n' \
      "${PIP_FIND_LINKS-unset}" "${PIP_ONLY_BINARY-unset}" >> "$PIP_AUDIT_ENV_LOG"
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
if [ -z "${FAKE_TIMEOUT_LIMIT+set}" ]; then
  printf '%s\n' "$(( $(cat "$FAKE_CLOCK") + duration ))" > "$FAKE_CLOCK"
fi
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
    if value == '${{ github.action_path }}':
        return str(ROOT)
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
