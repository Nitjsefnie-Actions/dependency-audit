# Sourced by action.yml. Bash 3.2 compatible.
verdicts=(python -I "$DEPENDENCY_AUDIT_ACTION_PATH/cargo_audit.py")
work=$(mktemp -d "$RUNNER_TEMP/cargo-audit.XXXXXX")
git ls-files -z -- ':(glob)**/Cargo.lock' > "$work/lockfiles"
git ls-files -z -- ':(glob)**/Cargo.toml' > "$work/manifests"
if [ ! -s "$work/lockfiles" ]; then
  echo "the workspace tracks no Cargo.lock — nothing was audited, so this run reports nothing about it"
  exit 1
fi
# The tools run where no configuration of the audited repository is read: it could name a
# program to run or an advisory to skip.
mkdir "$work/empty"
cd "$work/empty"
attempt=1
until LC_ALL=C git -c http.lowSpeedLimit=1000 -c http.lowSpeedTime=60 clone --quiet --depth 1 \
    https://github.com/RustSec/advisory-db "$work/advisory-db" 2> "$work/clone.err"; do
  "${verdicts[@]}" filter "$work/clone.err"
  if [ "$attempt" -eq 3 ] || grep -qiE 'not found|certificate|returned error: 4([013-9][0-9]|2[0-8])' "$work/clone.err"; then
    echo "the RustSec advisories could not be fetched on attempt $attempt of 3 — the lockfiles were NOT audited, so this run reports nothing about them"
    exit 1
  fi
  echo "attempt $attempt of 3 to fetch the RustSec advisories failed; retrying"
  attempt=$(( attempt + 1 ))
  sleep 30
done
failed=0
unread=0
while IFS= read -r -d '' lockfile <&3; do
  path=$GITHUB_WORKSPACE/$lockfile
  update=0
  cargo update --workspace --locked --manifest-path "${path%lock}toml" > "$work/update.txt" 2>&1 || update=$?
  metadata=0
  cargo metadata --no-deps --offline --format-version 1 --manifest-path "${path%lock}toml" \
    > "$work/metadata.json" 2> "$work/metadata.err" || metadata=$?
  audit=0
  cargo-audit audit --json --no-fetch --stale --no-yanked --db "$work/advisory-db" --file "$path" \
    > "$work/audit.json" 2> "$work/audit.err" || audit=$?
  "${verdicts[@]}" judge "$work" "$lockfile" "$update" "$metadata" "$audit" || failed=1
  if [ "$metadata" -ne 0 ]; then
    unread=1
  fi
done 3< "$work/lockfiles"
# What a lockfile covers is unknown when cargo could not read its workspace.
if [ "$unread" -eq 0 ]; then
  "${verdicts[@]}" uncovered "$work" || failed=1
fi
exit "$failed"
