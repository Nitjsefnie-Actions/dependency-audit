"""The harness that runs the composite action's own run: text.

_run_action runs the run: steps of action.yml in order, under bash as a
composite step runs them, each when its if: holds, with fakes only at the
external boundary: pip-audit (PyPI and the advisory services), python (pip's
network side), npm, pnpm, corepack, cargo, cargo-audit and git clone as one PATH stub, and
sleep, date and timeout (time) as BASH_ENV shell functions sharing a
fake clock, because a Git Bash PATH stub for sleep never intercepts and the
real sleep would run the backoff. Everything between them is the script text
parsed out of action.yml, or the tracked script it names, never retyped.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from collections import defaultdict
from pathlib import Path
from types import SimpleNamespace

import yaml
from _service import Service

ROOT = Path(__file__).resolve().parents[1]
ACTION = yaml.safe_load((ROOT / 'action.yml').read_text(encoding='utf-8'))

# One double for every executable, told apart by the name it runs under. A
# JavaScript or Cargo tool logs each call's directory and pins, then replays the call-th
# status ("hang" sleeps for real), stdout and stderr files of its plan. Any other
# call appends "$*" to its tool's log and the sequence log,
# then replays the call-th "status|payload" line of its tool's plan: status
# "N@S" runs S seconds of fake time (the timeout fake counts it when it wraps
# the call), and "hang" runs until a timeout kills it. A payload prefixed "err " goes to
# stderr, and one prefixed "json " is pip-audit's report; "\n" in a payload is
# a line break. Anything else fails.
_STUB = r"""#!/usr/bin/env bash
set -e
case ${0##*/} in
  npm | pnpm | corepack | cargo | cargo-audit | git)
    tool=${0##*/}
    if [ "$tool $1" = 'git ls-files' ]; then
      exec "$REAL_GIT" "$@"
    fi
    case "$tool $*" in
      'npm audit --json --package-lock-only --offline=false '\
'--ignore-scripts=true --include=dev --include=optional --include=peer --workspaces=null' \
          | 'npm config get workspace --workspaces=null' | 'pnpm audit --json' | 'pnpm --version' \
          | 'pnpm config get audit --json' \
          | 'corepack enable' | 'corepack install --global pnpm@'* \
          | 'corepack install -g pnpm@'* \
          | 'cargo update --workspace --locked --manifest-path '* \
          | 'cargo metadata --no-deps --offline --format-version 1 --manifest-path '* \
          | 'cargo-audit audit --json --no-fetch --stale --no-yanked --db '*' --file '* \
          | 'git -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=60 clone --quiet --depth 1 '\
'https://github.com/RustSec/advisory-db '*) ;;
      *)
        echo "stub: unmodelled call: $tool $*" >&2
        exit 97
        ;;
    esac
    printf '%s\n' "$tool: $*" >> "$SEQUENCE_LOG"
    printf '%s\tdir=%s\t' "$tool $*" "${PWD##*/}" >> "$JS_ENV_LOG"
    for pin in CARGO_NET_RETRY npm_config_registry npm_config_strict_ssl npm_config_audit_level \
        npm_config_ignore_scripts COREPACK_ENABLE_PROJECT_SPEC pnpm_config_registry \
        pnpm_config_strict_ssl pnpm_config_audit_level pnpm_config_ignore_pnpmfile \
        pnpm_config_ignore_scripts pnpm_config_optional pnpm_config_lockfile_dir \
        pnpm_config_git_branch_lockfile pnpm_config_merge_git_branch_lockfiles; do
      if [ -n "${!pin+set}" ]; then
        printf '%s=%s\t' "$pin" "${!pin}"
      fi
    done >> "$JS_ENV_LOG"
    echo >> "$JS_ENV_LOG"
    call=$(( $(cat "$JS_PLANS/$tool.count") + 1 ))
    printf '%s\n' "$call" > "$JS_PLANS/$tool.count"
    if [ ! -f "$JS_PLANS/$tool-$call.status" ]; then
      echo "stub: the $tool plan has no call $call" >&2
      exit 99
    fi
    cat "$JS_PLANS/$tool-$call.out"
    cat "$JS_PLANS/$tool-$call.err" >&2
    IFS=@ read -r status duration < "$JS_PLANS/$tool-$call.status"
    [ "$status" != hang ] || exec sleep 600
    printf '%s\n' "${duration:-0}" > "$CALL_DURATION"
    exit "$status"
    ;;
  python)
    if [ "$1" = -I ] && [ "$2" != -m ]; then
      exec "$REAL_PYTHON" "$@"
    fi
    isolated=
    if [ "$1" = -I ]; then
      isolated=-I
      shift
    fi
    # Without -I, -m imports the module from the working directory first, as python does.
    "$REAL_PYTHON" $isolated -c "import $2"
    case "$1 $2 $3" in
      '-m pip install' | '-m pip wheel' | '-m pip index') ;;
      "-m venv $3")
        mkdir -p "$3/bin"
        cp "$0" "$3/bin/python"
        printf '%s\n' "python: $*" >> "$SEQUENCE_LOG"
        exit 0
        ;;
      *)
        echo "python stub: unmodelled call: $*" >&2
        exit 97
        ;;
    esac
    # A venv has pip-audit only once an install's requirements name it.
    if [[ $0 == */dependency-audit-venv/* && $3 == install ]] \
        && grep -qi '^pip-audit' "${@: -1}"; then
      cp "$0" "${0%/*}/pip-audit"
    fi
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
    "$REAL_PYTHON" -c 'import pip'  # an unisolated child from here, as Python 3.11+ runs it
    env -u PYTHONSAFEPATH "$REAL_PYTHON" -m pip.__init__  # pip-audit's -m pip on Python 3.10
    tool=PIP_AUDIT
    ;;
  *)
    echo "stub: unmodelled tool ${0##*/}" >&2
    exit 97
    ;;
esac
# Only the pip index call may carry the job token, and a venv's tools log as such.
if [ -n "${DEPENDENCY_AUDIT_TOKEN+set}" ] && [ "$1 $2 $3" != '-m pip index' ]; then
  echo "stub: the job token reached ${0##*/} $*" >&2
  exit 95
fi
[[ $0 != */dependency-audit-venv/* ]] || set -- "(venv)" "$@"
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
    [ "${FAKE_TIMEOUT_LIMIT:-0}" -ne 0 ] || exec sleep 600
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
  'json '*)
    echo 'Found 1 known vulnerability in 1 package' >&2
    printf '%s\n' "${payload#json }" > "$PIP_AUDIT_OUTPUT"
    ;;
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
_TIME_FUNCTIONS = r"""git() {  # Git Bash puts its own git before any on PATH
  "$FAKE_GIT" "$@"
}
_fake_clock_advance() {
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

PLANNED = ('npm', 'pnpm', 'corepack', 'cargo', 'cargo-audit', 'git')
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


def _expression(value, inputs, steps):
    assert isinstance(value, str), f'the harness models only string env values, not {value!r}'
    if '${{' not in value:
        return value
    if value == '${{ github.action_path }}':
        return str(ROOT)
    if value == '${{ github.token }}':
        return 'job-token'
    match = re.fullmatch(r'\$\{\{ steps\.([a-z]+)\.outputs\.([a-z]+) \}\}', value)
    if match:
        return steps[match.group(1)]['outputs'].get(match.group(2), '')
    match = re.fullmatch(r'\$\{\{ inputs\.([a-z-]+) \}\}', value)
    assert match, f'the harness models no expression {value!r}'
    return inputs[match.group(1)]


def _condition(text, failed, contexts):
    """Evaluate an if: as GitHub does, over its steps, github and inputs contexts.

    Strings compare ignoring case, and an if: naming no status function also
    requires success(), that no earlier step failed. Nothing cancels a run.
    """
    body = re.fullmatch(r'\$\{\{ (.*) \}\}', text)
    body = body.group(1) if body else text

    def python(match):
        token = match.group()
        if token.startswith("'"):
            return repr(token[1:-1].casefold())
        if '.' not in token:
            return {'&&': ' and ', '||': ' or ', '!cancelled()': 'True'}[token]
        value = contexts
        for part in token.split('.'):
            value = value[part]
        return repr(value.casefold())
    code = re.sub(r"'[^']*'|&&|\|\||!cancelled\(\)|[a-z]+(?:\.[a-z_-]+)+", python, body)
    holds = eval(code or 'True', {'format': str.format})  # pylint: disable=eval-used
    return holds and ('!cancelled()' in body or not failed)


def _outputs(path):
    outputs = defaultdict(str)
    for line in path.read_text(encoding='utf-8').splitlines():
        name, separator, value = line.partition('=')
        assert separator, f'the harness models only name=value outputs, not {line!r}'
        outputs[name] = value
    return outputs


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding='utf-8', newline='\n')


def _run_action(tmp_path, files=(), audit_plan=(), pip_plan=(INSTALLED,), js_plans=None,
                failing_uses=(), event=None, base_files=None, api=None, prepare=None,
                event_name='push', service=None, **inputs):
    """Run the steps of action.yml in order, recording each one's outcome.

    A run: step whose if: holds runs, and a uses: step whose if: holds
    succeeds. ``files`` maps workspace paths to their text, or names stand-in
    files. ``js_plans`` maps npm, pnpm, corepack, cargo, cargo-audit and git's
    clone to their calls' (status, stdout, stderr). ``failing_uses`` names the
    ids of uses: steps that fail when they run. ``event`` is the payload (a
    push by default), and ``base_files`` the tree of o/r at main, served from
    a file:// API root holding nothing else unless ``api`` replaces it. A
    ``base_files`` text of ``-> target`` is a symlink member. ``prepare`` gets
    the written workspace. ``inputs`` are action inputs by their Python names;
    the rest keep their action.yml defaults.
    """
    assert set(failing_uses) <= {step.get('id') for step in ACTION['runs']['steps']
                                 if 'uses' in step}, failing_uses
    workspace = tmp_path / 'workspace'
    workspace.mkdir()
    if not isinstance(files, dict):
        files = {name: f'# stand-in for {name}\n' for name in files}
    for name, text in {'pip/__init__.py': 'raise SystemExit(5)\n', **files}.items():
        _write(workspace / name, text)
    if prepare:
        prepare(workspace)
    service = service or Service()
    stubs = tmp_path / 'stubs'
    plans = tmp_path / 'js-plans'
    for tool in PLANNED:
        _write(plans / f'{tool}.count', '0\n')
        for call, (status, out, err) in enumerate((js_plans or {}).get(tool, ()), 1):
            for suffix, text in (('status', f'{status}\n'), ('out', out), ('err', err)):
                _write(plans / f'{tool}-{call}.{suffix}', text)
    for tool in ('pip-audit', 'python', *PLANNED):
        _write(stubs / tool, _STUB)
        (stubs / tool).chmod(0o755)
    _write(tmp_path / 'bash-env.bash', _TIME_FUNCTIONS)
    _write(tmp_path / 'audit-plan.txt', ''.join(f'{line}\n' for line in audit_plan))
    _write(tmp_path / 'pip-plan.txt', ''.join(f'{line}\n' for line in pip_plan))
    _write(tmp_path / 'clock', '1000000\n')
    runner_temp = tmp_path / 'runner-temp'
    runner_temp.mkdir()
    _write(tmp_path / 'event.json', json.dumps(event or {'ref': 'refs/heads/main'}))
    if base_files is not None:
        (tmp_path / 'base').mkdir()
        for name, text in base_files.items():
            if not text.startswith('-> '):
                _write(tmp_path / 'base' / name, text)
        (tmp_path / 'api/repos/o/r/tarball').mkdir(parents=True)
        with tarfile.open(tmp_path / 'api/repos/o/r/tarball/main', 'w:gz') as archive:
            archive.add(tmp_path / 'base', arcname='o-r-0123abc')  # GitHub's one top directory
            for name, text in base_files.items():  # '-> target' is a symlink member
                if text.startswith('-> '):
                    link = tarfile.TarInfo(f'o-r-0123abc/{name}')
                    link.type, link.linkname = tarfile.SYMTYPE, text[3:]
                    archive.addfile(link)
    logs = {name: tmp_path / f'{name}.log'
            for name in ('audit', 'audit-env', 'js-env', 'pip', 'sequence', 'sleep', 'timeout')}

    values = {name: spec['default'] for name, spec in ACTION['inputs'].items()}
    for name, value in inputs.items():
        assert name.replace('_', '-') in values, name
        values[name.replace('_', '-')] = value
    if not {'pip_audit_requirements', 'requirements-pip-audit.txt'} & {*inputs, *files}:
        values['pip-audit-requirements'] = 'pip-audit.txt'  # which no default pattern matches
        _write(workspace / 'pip-audit.txt', 'pip-audit\n')
    environment = {key: value for key, value in os.environ.items()
                   if not key.upper().startswith(
                       ('PIP_', 'NPM_CONFIG_', 'PNPM_CONFIG_', 'COREPACK_', 'CARGO_', 'GIT_'))}
    environment.update(
        PATH=os.pathsep.join((str(stubs), environment['PATH'])),
        BASH_ENV=str(tmp_path / 'bash-env.bash'),
        GITHUB_WORKSPACE=str(workspace),
        GITHUB_EVENT_PATH=str(tmp_path / 'event.json'),
        GITHUB_API_URL=api if api is not None else (
            service.url if base_files is None else (tmp_path / 'api').as_uri()),
        GITHUB_SERVER_URL='https://github.com', GITHUB_REPOSITORY='o/r', GITHUB_RUN_ID='7',
        RUNNER_TEMP=str(runner_temp),
        REAL_PYTHON=Path(sys.executable).as_posix(),
        REAL_GIT=Path(shutil.which('git') or 'git').as_posix(),
        FAKE_CLOCK=str(tmp_path / 'clock'), FAKE_GIT=(stubs / 'git').as_posix(),
        CALL_DURATION=str(tmp_path / 'call-duration'),
        PIP_AUDIT_PLAN=str(tmp_path / 'audit-plan.txt'),
        PIP_AUDIT_COUNT=str(tmp_path / 'audit.count'),
        PIP_AUDIT_LOG=str(logs['audit']),
        PIP_AUDIT_ENV_LOG=str(logs['audit-env']),
        PIP_PLAN=str(tmp_path / 'pip-plan.txt'),
        PIP_COUNT=str(tmp_path / 'pip.count'),
        PIP_LOG=str(logs['pip']),
        JS_PLANS=str(plans), JS_ENV_LOG=str(logs['js-env']),
        SEQUENCE_LOG=str(logs['sequence']),
        SLEEP_LOG=str(logs['sleep']), TIMEOUT_LOG=str(logs['timeout']))

    stdout, stderr, report, returncode, failed_step = '', '', '', 0, None
    payload = {'ref': '', **(event or {})}
    payload['repository'] = {'default_branch': '', **payload.get('repository', {})}
    github = {'event_name': event_name, 'ref': payload['ref'], 'event': payload}
    steps, outcomes = {}, {}
    names = [step['name'] for step in ACTION['runs']['steps']]
    for index, step in enumerate(ACTION['runs']['steps']):
        outcome, outputs = 'skipped', defaultdict(str)
        if not _condition(step.get('if', ''), failed_step is not None,
                          {'steps': steps, 'github': github, 'inputs': values}):
            pass
        elif 'uses' in step:
            outcome = 'failure' if step.get('id') in failing_uses else 'success'
            if outcome == 'failure' and failed_step is None:
                returncode, failed_step = 1, index
        else:
            assert step['shell'] == 'bash', step['name']
            assert step['working-directory'] == '${{ github.workspace }}', step['name']
            script = tmp_path / f'step-{index}.sh'
            _write(script, step['run'])
            output = tmp_path / f'step-{index}.output'
            _write(output, '')
            step_environment = dict(environment, GITHUB_OUTPUT=str(output))
            step_environment.update({key: _expression(value, values, steps)
                                     for key, value in step.get('env', {}).items()})
            if 'DEPENDENCY_AUDIT_OSV_URL' in step_environment:
                step_environment['DEPENDENCY_AUDIT_OSV_URL'] = f'{service.url}/osv/'
            # A composite step's `shell: bash` is bash --noprofile --norc -eo pipefail {0}.
            result = subprocess.run(
                [_action_bash(), '--noprofile', '--norc', '-eo', 'pipefail', str(script)],
                cwd=workspace, env=step_environment, capture_output=True, text=True,
                encoding='utf-8', timeout=120)
            late = index > names.index('Audit the Cargo lockfiles')
            stdout, report = stdout + result.stdout * (not late), report + result.stdout * late
            stderr += result.stderr
            outputs = _outputs(output)
            outcome = 'success' if result.returncode == 0 else 'failure'
            if result.returncode != 0 and failed_step is None:
                returncode, failed_step = result.returncode, index
        outcomes[step['name']] = outcome
        if 'id' in step:
            steps[step['id']] = {'outcome': outcome, 'outputs': outputs}

    service.shutdown()
    service.server_close()

    def lines(path):
        return path.read_text(encoding='utf-8').splitlines() if path.exists() else []

    run = SimpleNamespace(
        returncode=returncode, stdout=stdout, stderr=stderr, failed_step=failed_step,
        outcomes=outcomes, report=report, service=service,
        js_env=[(call, dict(pin.split('=', 1) for pin in pins.split('\t') if pin))
                for call, _, pins in (line.partition('\t') for line in lines(logs['js-env']))],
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


def _requirements(argv):
    return [argv[index + 1] for index, token in enumerate(argv) if token == '--requirement']


def _audited(run):
    return [_requirements(argv)[0] if _requirements(argv) else argv[-1] for argv in run.audits]
