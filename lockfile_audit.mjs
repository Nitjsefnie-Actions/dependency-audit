// action.yml's JavaScript audit: `node lockfile_audit.mjs npm|pnpm ATTEMPT EXIT DIRECTORY`
// classifies one attempt's DIRECTORY/audit.json, prints its verdict and exits 0 (clean),
// 1 (failed) or 75 (transient, retried by action.yml); `filter FILE` prints FILE filtered;
// `limit SECONDS COMMAND...` runs COMMAND and kills it after SECONDS, exiting 124 as `timeout` does.
import { spawn, spawnSync } from 'node:child_process';
import { appendFileSync, readFileSync } from 'node:fs';
import { constants } from 'node:os';
import { join } from 'node:path';

const ATTEMPTS = 3;
const COMMANDS = {
  npm: 'npm audit --json --package-lock-only --offline=false --ignore-scripts=true --include=dev --include=optional --include=peer --workspaces=null',
  pnpm: 'pnpm audit --json',
};

// Every lockfile or manager byte prints through this or the range check below,
// so none can start a workflow command, end a line, or carry a percent sign or colon.
const safe = (value) => String(value).replace(/[^A-Za-z0-9@/._~+\- ]/gu, '?');
const range = (value) => (/^[0-9A-Za-z.*<>=|, ~^+-]+$/.test(value) ? value : safe(value));
const isMap = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);
const retryable = (status) => status === 429 || (status >= 500 && status <= 599);
const unreachable = (reason) => ['unreachable', reason ? safe(reason) : 'the error report gave no reason'];
const count = (number, noun) => `${number} ${noun}${number === 1 ? '' : 's'}`;

function read(path) {
  try {
    return readFileSync(path, 'utf8');
  } catch {
    return '';
  }
}

function printFiltered(path) {
  const text = read(path).replace(/\n$/, '');
  if (text) {
    for (const line of text.split('\n')) console.log(safe(line));
  }
}

// The records findings.py reads. Without a GHSA id, the registry's own number is the identifier.
function record(directory, source, findings) {
  const text = findings.flatMap(({ url, number, versions, ...finding }) => {
    const ids = [/GHSA(?:-\w{4}){3}/.exec(url)?.[0] ?? `npm-${number}`];
    return (versions.length > 0 ? versions : ['of an unknown version'])
      .map((version) => `${JSON.stringify({ ids, ...finding, version, source })}\n`);
  }).join('');
  if (text) appendFileSync(join(directory, 'dependency-audit-findings'), text);
}

// Whether a version is in an npm range; an unreadable range or version counts as in it.
function inRange(version, text) {
  const numbers = (value) => value.split(/[-+]/)[0].split('.').map(Number);
  return String(text).split('||').some((part) => part.trim().split(/\s+/).every((comparator) => {
    const [, operator, bound] = /^(<=|>=|<|>|=?)(\d+\.\d+\.\d+\S*)$/.exec(comparator) ?? [];
    if (bound === undefined) return true;
    const [left, right] = [numbers(version), numbers(bound)];
    const index = [0, 1, 2].find((place) => left[place] !== right[place]);
    const order = index === undefined ? 0 : left[index] - right[index];
    if (Number.isNaN(order)) return true;
    return { '<': order < 0, '<=': order <= 0, '>': order > 0, '>=': order >= 0 }[operator] ?? order === 0;
  }));
}

// npm's report names the nodes it found, not their versions, which the lockfile holds.
function npmFindings(entries) {
  const source = read('npm-shrinkwrap.json') ? 'npm-shrinkwrap.json' : 'package-lock.json';
  let lockfile = {};
  try {
    lockfile = JSON.parse(read(source));
  } catch { /* npm read it, so only the versions stay unknown */ }
  const installed = (node) => lockfile.packages?.[node]?.version ?? node.split(/(?:^|\/)node_modules\//).slice(1)
    .reduce((parent, name) => parent?.dependencies?.[name], lockfile)?.version;
  const findings = entries.flatMap((entry) => (Array.isArray(entry?.via) ? entry.via : []).filter(isMap)
    .map((advisory) => {
      const versions = [...new Set((entry.nodes ?? []).map(installed).filter(Boolean))]
        .filter((version) => inRange(version, advisory.range));
      return { url: advisory.url, number: advisory.source, title: String(advisory.title),
        package: String(advisory.name), versions, fixed: null };
    }));
  return [source, findings];
}

function pnpmFindings(advisories) {
  return ['pnpm-lock.yaml', advisories.filter(isMap).map((advisory) => ({
    url: advisory.github_advisory_id, number: advisory.id, title: String(advisory.title),
    package: String(advisory.module_name), fixed: [String(advisory.patched_versions)],
    versions: [...new Set((advisory.findings ?? []).map((finding) => String(finding.version)))] }))];
}

function npmTransportFailure(message) {
  // A certificate the runner rejects is rejected on every attempt. getaddrinfo's reason holds a hostname.
  if (/^request to \S+ failed, reason: (?!getaddrinfo ).*(?:certificate|signature digest algorithm|path length constraint)/
    .test(message)) return false;
  // When every address fails, npm can leave the reason empty.
  return /^request to https?:\/\/\S+ failed, reason:(?: |$)/.test(message)
    || /^network timeout at: https?:\/\/\S+$/.test(message)
    || /^Invalid response body while trying to fetch https?:\/\/\S+: Idle timeout reached for host /.test(message)
    || /\b(?:ENOTFOUND|EAI_AGAIN|ECONNRESET|ECONNREFUSED|ETIMEDOUT|socket hang up)\b/.test(message);
}

function npmVerdict(report, code) {
  if (report.error) {
    if (report.error.code === 'ENOLOCK') return ['unreadable', 'the workspace has no package-lock.json'];
    const status = report.statusCode;
    if (Number.isInteger(status) && retryable(status)) return ['transient', `the advisory endpoint answered ${status}`];
    if (status === undefined && typeof report.message === 'string' && npmTransportFailure(report.message)) {
      return ['transient', safe(report.message)];
    }
    return unreachable(report.message || report.error.summary);
  }
  if (!isMap(report.vulnerabilities)) return ['unreadable', 'the report carried neither an error nor a vulnerabilities field'];
  // Fail closed: only npm's info severity is below low.
  const found = Object.values(report.vulnerabilities).filter((entry) => entry?.severity !== 'info');
  const listing = found.flatMap((entry) => (Array.isArray(entry?.via) ? entry.via : []))
    .filter(isMap)
    .map((advisory) => `  ${safe(advisory.name)} ${safe(advisory.severity)}: ${safe(advisory.title)}`
      + ` (vulnerable ${range(advisory.range)}) ${safe(String(advisory.url).split('/').pop())}`);
  if (found.length > 0) return ['advisories', `${count(found.length, 'vulnerable package')} of severity low or above`, listing, npmFindings(found)];
  if (code === '0') return ['clean', 'no known vulnerability of severity low or above'];
  return ['unreadable', `the report carried no finding of severity low or above but npm exited ${code}`];
}

function pnpmVerdict(report, code) {
  if (report.error) {
    if (report.error.code === 'ERR_PNPM_AUDIT_NO_LOCKFILE') return ['unreadable', 'the workspace has no pnpm-lock.yaml'];
    const statuses = [...String(report.error.message).matchAll(/responded with (\d{3})\b/g)].map((match) => Number(match[1]));
    if (statuses.length > 0 && statuses.every(retryable)) {
      return ['transient', `the advisory endpoint answered ${statuses.join(' and ')}`];
    }
    return unreachable(report.error.message);
  }
  if (!isMap(report.advisories)) return ['unreadable', 'the report carried neither an error nor an advisories field'];
  const advisories = Object.values(report.advisories);
  const listing = advisories.filter(isMap).map((advisory) => `  ${safe(advisory.module_name)} ${safe(advisory.severity)}:`
    + ` ${safe(advisory.title)} (vulnerable ${range(advisory.vulnerable_versions)},`
    + ` patched ${range(advisory.patched_versions)}) ${safe(advisory.github_advisory_id)}`);
  if (advisories.length > 0) return ['advisories', count(advisories.length, 'advisory finding'), listing, pnpmFindings(advisories)];
  if (code === '0') return ['clean', 'no known vulnerability of severity low or above'];
  return ['unreadable', `the report carried an empty advisories map but pnpm exited ${code}`];
}

function audit(manager, attempt, code, directory) {
  let report;
  try {
    report = JSON.parse(readFileSync(join(directory, 'audit.json'), 'utf8')) ?? {};
  } catch {
    report = undefined;
  }
  // action.yml runs the audit under `timeout 120` or `limit 120`, which exit 124 when they kill it.
  const missing = code === '124'
    ? ['transient', 'the audit was killed after 120 seconds without a report']
    : ['unreadable', 'the audit produced no JSON report'];
  const [verdict, detail, listing, findings] = report === undefined
    ? missing
    : (manager === 'npm' ? npmVerdict : pnpmVerdict)(report, code);
  console.log(`attempt ${attempt} of ${ATTEMPTS}, ${COMMANDS[manager]} exited ${code}: ${verdict} — ${detail}`);
  if (verdict === 'clean') return 0;
  if (verdict === 'advisories') {
    for (const line of listing) console.log(line);
    record(directory, ...findings);
    return 1;
  }
  printFiltered(join(directory, 'audit.err'));
  if (verdict !== 'transient') {
    console.log(`${detail} — the lockfile was NOT audited, so this run reports nothing about it`);
    return 1;
  }
  if (Number(attempt) < ATTEMPTS) return 75;
  console.log(`${detail} — the advisory endpoint was still unavailable after ${ATTEMPTS} attempts`);
  return 1;
}

function limit(seconds, command, ...args) {
  // Kill the whole tree, as `timeout` kills its group; on POSIX, via a group of its own.
  const windows = process.platform === 'win32';
  const child = spawn(command, args, { stdio: 'inherit', detached: !windows });
  let killed = false;
  const timer = setTimeout(() => {
    killed = true;
    if (windows) spawnSync('taskkill', ['/pid', String(child.pid), '/t', '/f'], { stdio: 'ignore' });
    else process.kill(-child.pid, 'SIGTERM');
  }, Number(seconds) * 1000);
  // Reaping the child runs this at once, so no timer fires once the group is gone.
  child.on('exit', (code, signal) => {
    clearTimeout(timer);
    process.exitCode = killed ? 124 : code ?? 128 + constants.signals[signal];
  });
}

// exitCode rather than exit(), which can cut off output still queued on a Windows pipe.
const [mode, ...rest] = process.argv.slice(2);
if (mode === 'filter') {
  printFiltered(rest[0]);
} else if (mode === 'limit') {
  limit(...rest);
} else {
  process.exitCode = audit(mode, ...rest);
}
