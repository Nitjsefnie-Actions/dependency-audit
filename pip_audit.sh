# The script of action.yml's step "Install pip-audit and audit the manifests",
# which sources it: it runs in that step's bash -eo pipefail shell, reading the
# step's env. Bash 3.2 compatible, so the tests run it on macOS's /bin/bash too.
shopt -s nullglob
# Whitespace-separated inputs are split with globbing off.
set -f
patterns=()
for word in $DEPENDENCY_AUDIT_MANIFESTS; do
  patterns+=("$word")
done
wheel_patterns=()
for word in $DEPENDENCY_AUDIT_SDIST_WHEELS_FOR; do
  wheel_patterns+=("$word")
done
audit_options=()
for word in $DEPENDENCY_AUDIT_AUDIT_OPTIONS; do
  audit_options+=("$word")
done
ignore_args=()
while IFS= read -r line; do
  for id in ${line%%#*}; do
    ignore_args+=(--ignore-vuln "$id")
  done
done <<< "$DEPENDENCY_AUDIT_IGNORE_VULNS"
set +f

manifests=()
for pattern in "${patterns[@]}"; do
  case $pattern in
    *'*'* | *'?'* | *'['*) ;;
    *)
      if [ ! -f "$pattern" ]; then
        echo "the listed manifest $pattern does not exist" >&2
        exit 1
      fi
      ;;
  esac
  for match in $pattern; do
    manifests+=("$match")
  done
done
if [ "${#manifests[@]}" -eq 0 ]; then
  echo "no manifest matches '$DEPENDENCY_AUDIT_MANIFESTS'; nothing to audit" >&2
  exit 1
fi
if [ ! -f "$DEPENDENCY_AUDIT_PIP_AUDIT_REQUIREMENTS" ]; then
  echo "input pip-audit-requirements names $DEPENDENCY_AUDIT_PIP_AUDIT_REQUIREMENTS, which does not exist: commit it, with a line that pins pip-audit" >&2
  exit 1
fi
# A stock macOS has no timeout; there node kills the attempt, as in the npm audit.
limiter=(timeout)
through=()
if [ "$DEPENDENCY_AUDIT_AUDIT_RETRY" = window ] && ! command -v timeout > /dev/null; then
  if ! command -v node > /dev/null; then
    echo "input audit-retry 'window' needs the timeout command or Node on the runner" >&2
    exit 1
  fi
  limiter=(node "$DEPENDENCY_AUDIT_ACTION_PATH/lockfile_audit.mjs" limit)
  through=("$BASH" -c '"$@"' bash)
fi

if [ "$DEPENDENCY_AUDIT_PYPROJECT_EXTRAS" = true ]; then
  extras=$RUNNER_TEMP/dependency-audit-extras.txt
  python -I - > "$extras" <<'PY'
import pathlib
import tomllib

project = tomllib.loads(pathlib.Path('pyproject.toml').read_text(encoding='utf-8'))
for requirements in project.get('project', {}).get('optional-dependencies', {}).values():
    for requirement in requirements:
        print(requirement)
PY
  cat "$extras"
  if [ ! -s "$extras" ]; then
    echo "pyproject.toml declares no extras, so the audit would cover less than it claims" >&2
    exit 1
  fi
fi

local_manifest=$DEPENDENCY_AUDIT_LOCAL_VERSION_MANIFEST
if [ -n "$local_manifest" ]; then
  derived=$RUNNER_TEMP/dependency-audit-local-version.txt
  sed -En 's#^([A-Za-z0-9._-]+) @ [^ ]*/[^/ ]+-([0-9][0-9.]*)(%2B|\+)[^/ ]*\.whl.*#\1==\2#p' \
    "$local_manifest" > "$derived"
  if [ "$(wc -l < "$derived")" -ne 1 ]; then
    echo "$local_manifest does not pin exactly one local-version wheel, so its public release cannot be derived" >&2
    exit 1
  fi
  cat "$derived"
fi

pip_retry=()
if [ "$DEPENDENCY_AUDIT_INSTALL_RETRY" = pip ]; then
  pip_retry=(--retries 8 --timeout 60)
fi
run_pip() {
  if [ "$DEPENDENCY_AUDIT_INSTALL_RETRY" != whole-command ]; then
    "$@"
    return
  fi
  pip_start=$(date +%s)
  pause=1
  until "$@"; do
    pip_status=$?
    if [ $(( $(date +%s) - pip_start + pause )) -gt 300 ]; then
      return "$pip_status"
    fi
    echo "exit $pip_status, retrying in ${pause}s" >&2
    sleep "$pause"
    pause=$(( pause * 2 ))
  done
}
# -I: a pip/ package committed to the workspace cannot stand in for pip.
install=(python -I -m pip install)
if [ "$DEPENDENCY_AUDIT_REQUIRE_HASHES" = true ]; then
  install+=(--require-hashes)
fi
if [ "$DEPENDENCY_AUDIT_ONLY_BINARY" = true ]; then
  install+=(--only-binary=:all:)
fi
# Python before 3.11 ignores PYTHONSAFEPATH, so for each python -m pip-audit
# starts, this drops the workspace python puts first on sys.path.
safe_path=$RUNNER_TEMP/dependency-audit-safe-path
mkdir -p "$safe_path"
cat > "$safe_path/sitecustomize.py" <<'PY'
import os
import runpy
import sys

run_module_as_main = runpy._run_module_as_main


def _run_module_as_main(*args, **kwargs):
    if sys.path and sys.path[0] == os.getcwd():
        del sys.path[0]
    return run_module_as_main(*args, **kwargs)


runpy._run_module_as_main = _run_module_as_main
PY
export PYTHONPATH=$safe_path

out=$RUNNER_TEMP/dependency-audit.out
found=0
# What brings the packages in, where the label is no file.
source=
# The job's own win.
export PIP_AUDIT_FORMAT="${PIP_AUDIT_FORMAT:-json}"
export PIP_AUDIT_OUTPUT="${PIP_AUDIT_OUTPUT:-$RUNNER_TEMP/dependency-audit.json}"
with_wheels=0
auditor=pip-audit
call_options=("${audit_options[@]}")
# One pip-audit invocation, its output and report appended to $out.
pip_audit() {
  rm -f "$PIP_AUDIT_OUTPUT"
  run_status=0
  run_pip_audit "$@" || run_status=$?
  python -I "$DEPENDENCY_AUDIT_ACTION_PATH/findings.py" pip "$PIP_AUDIT_OUTPUT" "${source:-$label}" >> "$out"
  return "$run_status"
}
# Under window, an attempt still running 45 seconds after it began is killed.
run_pip_audit() {
  call=("$auditor" --progress-spinner off "${call_options[@]}" "$@" "${ignore_args[@]}")
  if [ "$with_wheels" -eq 1 ]; then
    call=(env "PIP_FIND_LINKS=$wheels" "PIP_ONLY_BINARY=$wheel_names" "${call[@]}")
  fi
  if [ "$DEPENDENCY_AUDIT_AUDIT_RETRY" != window ]; then
    "${call[@]}" >> "$out" 2>&1
    return
  fi
  limit=$(( attempt_start + 45 - $(date +%s) ))
  call_status=124
  # timeout 0 would never kill, so a spent budget skips the call.
  if [ "$limit" -gt 0 ]; then
    call_status=0
    "${limiter[@]}" "$limit" "${through[@]}" "${call[@]}" >> "$out" 2>&1 || call_status=$?
  fi
  if [ "$call_status" -eq 124 ]; then
    killed=1
    echo "pip-audit was still running 45 seconds into the attempt; killed" >> "$out"
  fi
  return "$call_status"
}
# For derived files, which carry no hashes.
derived_options=()
for option in "${audit_options[@]}"; do
  case $option in
    --require-hashes | --disable-pip | --no-deps) ;;
    *) derived_options+=("$option") ;;
  esac
done
# audit_others FILE SOURCE OPTION...: the pins other_platforms.py writes, which
# are not resolved, as another platform's package may not install here.
audit_others() {
  local file=$1 source=$2 pins call_options
  shift 2
  rm -f "$RUNNER_TEMP"/dependency-audit-others-*.txt
  python -I "$DEPENDENCY_AUDIT_ACTION_PATH/other_platforms.py" "$file"
  call_options=("${derived_options[@]}" "$@" --no-deps --disable-pip)
  for pins in "$RUNNER_TEMP"/dependency-audit-others-*.txt; do
    echo "auditing the pins of $file whose marker is false on this runner:"
    cat "$pins"
    audit "the pins of $file whose marker is false on this runner" pip_audit --requirement "$pins"
  done
}
audit_local_pair() {
  pip_audit --vulnerability-service osv --requirement "$local_manifest" &&
    pip_audit --vulnerability-service osv --no-deps --disable-pip --requirement "$derived"
}
classify() {
  local transport='connection (aborted|reset|error)|read timed out|temporary failure in name resolution|failed to establish a new connection|failed to resolve .*\(\[errno|\(connect timeout='
  transport+="|Failed to upgrade \`pip\`"
  transport+='|Could not connect to (PyPI|OSV).*vulnerability feed|SSLEOFError\('
  # An advisory's description can hold any phrase matched below.
  if grep -qE '^Found [0-9]+ known vulnerabilit(y|ies)' "$out"; then
    verdict=finding
    return
  fi
  case $DEPENDENCY_AUDIT_RETRY_ON in
    transport-and-service)
      if grep -qiE '4[0-9][0-9] Client Error' "$out" \
          && ! grep -qiE '429 (Client Error|Too Many Requests)' "$out"; then
        verdict=client-error
      elif grep -qiE "$transport" "$out" \
          || grep -qiE '(^|[[:space:]])[[:alnum:]_.]*SSLError:' "$out" \
          || grep -qiE '5[0-9][0-9] Server Error|502 Bad Gateway|503 Service Unavailable|504 Gateway Timeout|429 (Client Error|Too Many Requests)' "$out" \
          || grep -qiE '(^|[[:space:]])(pip_audit\._service\.interface\.)?ServiceError:' "$out"; then
        verdict=retry
      else
        verdict=finding
      fi
      ;;
    transport)
      if grep -qiE "$transport" "$out"; then
        verdict=retry
      else
        verdict=finding
      fi
      ;;
    index)
      # The 429 exception holds only on the line the 4xx matched.
      if awk '/4[0-9][0-9] Client Error/ && !/429/ { found = 1 } END { exit !found }' "$out"; then
        verdict=client-error
      elif grep -qiE 'SSLError|Could not connect to (PyPI|OSV).*vulnerability feed|connection (abort|aborted|reset|error)|failed to establish a new connection|failed to resolve .*\(\[errno|\(connect timeout=|failed to upgrade .pip.|read timed out|temporary failure in name resolution|5[0-9][0-9] (Server Error|Bad Gateway|Service Unavailable|Gateway Timeout)|429 (Client Error|Too Many Requests)' "$out"; then
        verdict=retry
      else
        verdict=finding
      fi
      ;;
  esac
}
# audit LABEL COMMAND...: run COMMAND as attempts until it passes, a
# failure is final, or the schedule allows no further attempt. A finding
# lets the later audits run.
audit() {
  label=$1
  shift
  attempt=0
  pause=5
  first_start=$(date +%s)
  while :; do
    attempt=$(( attempt + 1 ))
    attempt_start=$(date +%s)
    killed=0
    : > "$out"
    if "$@"; then
      cat "$out"
      return 0
    fi
    verdict=retry
    if [ "$killed" -eq 0 ]; then
      classify
    fi
    if [ "$verdict" = client-error ]; then
      echo "pip-audit failed with a non-retryable 4xx client error:" >&2
      cat "$out" >&2
      exit 1
    fi
    if [ "$verdict" = finding ]; then
      echo "pip-audit reported findings:" >&2
      cat "$out" >&2
      found=1
      return 0
    fi
    if [ "$DEPENDENCY_AUDIT_AUDIT_RETRY" = window ]; then
      # Doubling from 5 reaches 75 seconds before it reaches its 60-second cap.
      if [ $(( $(date +%s) - first_start + pause )) -gt 75 ]; then
        break
      fi
      delay=$pause
      pause=$(( pause * 2 ))
    else
      delay=$(( attempt * 15 ))
    fi
    echo "attempt $attempt: transport/service failure, retrying"
    tail -n 5 "$out"
    sleep "$delay"
    if [ "$DEPENDENCY_AUDIT_AUDIT_RETRY" != window ] && [ "$attempt" -eq 3 ]; then
      break
    fi
  done
  echo "pip-audit exhausted $attempt attempts on $label after a transport/service failure:" >&2
  cat "$out" >&2
  exit 1
}

# The extra audits manifest_sources.py planned: requirements behind a package
# source line the pull request adds, against the base branch's own sources.
# They run before any audit of a pull-request-named source, whose build code
# could change what a later audit sees.
sources=$RUNNER_TEMP/dependency-audit-sources
base_files=()
base_labels=()
if [ -f "$sources/audits.txt" ]; then
  while IFS=$'\t' read -r file label; do
    base_files+=("$file")
    base_labels+=("$label")
  done < "$sources/audits.txt"
fi
audit_against_base() {
  auditor=$1
  call_options=("${derived_options[@]}")
  index=0
  while [ "$index" -lt "${#base_files[@]}" ]; do
    echo "auditing ${base_labels[$index]} against the base branch's sources"
    audit "${base_labels[$index]} against the base branch's sources" pip_audit --requirement "${base_files[$index]}"
    index=$(( index + 1 ))
  done
  # No source the pull request names is resolved once these found something.
  if [ "$found" -ne 0 ]; then
    exit 1
  fi
  auditor=pip-audit
  call_options=("${audit_options[@]}")
}
# A new source line in pip-audit's own manifest could install a fake pip-audit,
# so the extra audits then use one installed from the base branch's sources.
if [ -f "$sources/pip-audit.txt" ]; then
  venv=$RUNNER_TEMP/dependency-audit-venv
  python -I -m venv "$venv"
  venv_bin=$venv/bin
  if [ -d "$venv/Scripts" ]; then
    venv_bin=$venv/Scripts
  fi
  venv_install=("$venv_bin/python" -I -m pip install)
  if [ "$DEPENDENCY_AUDIT_ONLY_BINARY" = true ]; then
    venv_install+=(--only-binary=:all:)
  fi
  run_pip "${venv_install[@]}" "${pip_retry[@]}" -r "$(cat "$sources/pip-audit.txt")"
  audit_against_base "$venv_bin/pip-audit"
fi
run_pip "${install[@]}" "${pip_retry[@]}" -r "$DEPENDENCY_AUDIT_PIP_AUDIT_REQUIREMENTS"
if [ ! -f "$sources/pip-audit.txt" ]; then
  audit_against_base pip-audit
fi

wheels=$RUNNER_TEMP/dependency-audit-wheels
wheel_manifests=()
if [ -n "$DEPENDENCY_AUDIT_SDIST_WHEELS" ]; then
  for pattern in "${wheel_patterns[@]}"; do
    for match in $pattern; do
      wheel_manifests+=("$match")
    done
  done
  wheel_names=$(awk '/^[A-Za-z0-9]/ { sub(/[^A-Za-z0-9._-].*$/, ""); printf "%s%s", sep, $0; sep = "," }' \
    "$DEPENDENCY_AUDIT_SDIST_WHEELS")
  run_pip python -I -m pip wheel --require-hashes --only-binary=:all: "--no-binary=$wheel_names" \
    "${pip_retry[@]}" -r "$DEPENDENCY_AUDIT_SDIST_WHEELS" -w "$wheels"
fi

source=pyproject.toml
if [ "$DEPENDENCY_AUDIT_PROJECT" = true ]; then
  echo "auditing the project (pyproject.toml)"
  audit "the project (pyproject.toml)" pip_audit .
  audit_others pyproject.toml pyproject.toml
fi
if [ "$DEPENDENCY_AUDIT_PYPROJECT_EXTRAS" = true ]; then
  echo "auditing $extras"
  audit "$extras" pip_audit --requirement "$extras"
  audit_others "$extras" pyproject.toml
fi
source=
for manifest in "${manifests[@]}"; do
  with_wheels=0
  for wheel_manifest in "${wheel_manifests[@]}"; do
    if [ "$manifest" = "$wheel_manifest" ]; then
      with_wheels=1
    fi
  done
  echo "auditing $manifest"
  audit "$manifest" pip_audit --requirement "$manifest"
  audit_others "$manifest" "$manifest"
done
with_wheels=0
if [ -n "$local_manifest" ]; then
  echo "auditing $local_manifest"
  audit "$local_manifest" audit_local_pair
  if grep -q 'Skip Reason' "$out"; then
    echo "pip-audit skipped a requirement it did not audit:" >&2
    cat "$out" >&2
    exit 1
  fi
  audit_others "$local_manifest" "$local_manifest" --vulnerability-service osv
fi
exit "$found"
