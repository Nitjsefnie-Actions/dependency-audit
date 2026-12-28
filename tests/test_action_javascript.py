"""The npm and pnpm lockfile audits, run through the action's own run: text and real node."""
import json

import pytest
from _action_harness import _TIME_FUNCTIONS, CLEAN, _run_action

NPM = ('npm audit --json --package-lock-only --offline=false --ignore-scripts=true'
       ' --include=dev --include=optional --include=peer --workspaces=null')
WORKSPACE_GET = 'npm config get workspace --workspaces=null'
WORKSPACE_UNSET = (0, '\n', '')
PNPM = 'pnpm audit --json'
PIP_STEP = 'Install pip-audit and audit the manifests'
SOURCES_STEP = "Compare the manifests' package sources with the base branch"
AUDIT_STEP = 'Audit the JavaScript lockfile'
JS_STEPS = ('Set up Node', 'Install pnpm', AUDIT_STEP)
LATER = ('Install cargo-audit', 'Audit the Cargo lockfiles', 'Set up Python for the report',
         'File an issue for each vulnerability')
REGISTRY = 'https://registry.npmjs.org/'
NPM_PINS = {'npm_config_registry': REGISTRY, 'npm_config_strict_ssl': 'true',
            'npm_config_audit_level': 'low', 'npm_config_ignore_scripts': 'true'}
PNPM_PINS = {'COREPACK_ENABLE_PROJECT_SPEC': '0', 'pnpm_config_registry': REGISTRY,
             'pnpm_config_strict_ssl': 'true', 'pnpm_config_audit_level': 'low',
             'pnpm_config_ignore_pnpmfile': 'true', 'pnpm_config_ignore_scripts': 'true',
             'pnpm_config_optional': 'true', 'pnpm_config_lockfile_dir': '.',
             'pnpm_config_git_branch_lockfile': 'false',
             'pnpm_config_merge_git_branch_lockfiles': 'false'}
INSTALLED = ((0, '', ''), (0, '', ''))
VERSION, CONFIG = (0, '12.23.0\n', ''), (0, 'null\n', '')
CLEAN_LINE = 'clean — no known vulnerability of severity low or above'
NOT_AUDITED = ' — the lockfile was NOT audited, so this run reports nothing about it'
UNAVAILABLE = ' — the advisory endpoint was still unavailable after 3 attempts'
KILLED = 'the audit was killed after 120 seconds without a report'
HOSTILE = 'x::error::y%0Az\nw: v'
HOSTILE_PRINTED = 'x??error??y?0Az?w? v'
LODASH = 'lodash high: Command Injection in lodash (vulnerable <4.17.21'
LODASH_GHSA = 'GHSA-35jh-r3h4-6jhm'

# The shapes npm 11.13.0 printed against a stub registry (headers trimmed).
BULK = 'https://registry.npmjs.org/-/npm/v1/security/advisories/bulk'
BULK_PRINTED = 'https?//registry.npmjs.org/-/npm/v1/security/advisories/bulk'
TRANSPORT = (f'request to {BULK} failed, reason: ', f'network timeout at: {BULK}', 'Invalid '
             f'response body while trying to fetch {BULK}: Idle timeout reached for host `x`')


def npm_http(status):
    return json.dumps({'message': f'{status} Answer - POST {BULK} - x', 'method': 'POST',
                       'uri': BULK, 'statusCode': status, 'body': {'error': 'x'},
                       'error': {'summary': '', 'detail': ''}})


NPM_NO_LOCKFILE = json.dumps({'error': {
    'code': 'ENOLOCK', 'summary': 'This command requires an existing lockfile.',
    'detail': 'Try creating one first with: npm i --package-lock-only'}})


def npm_entry(name, severity, title='Command Injection in lodash', vulnerable='<4.17.21',
              ghsa=LODASH_GHSA):
    advisory = {'source': 1106913, 'name': name, 'dependency': name, 'title': title,
                'url': f'https://github.com/advisories/{ghsa}', 'severity': severity,
                'cwe': ['CWE-77'], 'cvss': {'score': 7.2}, 'range': vulnerable}
    return {'name': name, 'severity': severity, 'isDirect': True, 'via': [advisory],
            'effects': [], 'range': '4.17.20', 'nodes': [f'node_modules/{name}'],
            'fixAvailable': True}


def npm_report(*entries):
    return json.dumps({'auditReportVersion': 2,
                       'vulnerabilities': {entry['name']: entry for entry in entries},
                       'metadata': {'vulnerabilities': {'total': len(entries)}}})


INFO = npm_entry('minimist', 'info', 'Prototype Pollution in minimist', '>=1.0.0 <1.2.6',
                 'GHSA-vh95-rmgr-6w4m')

# The shapes of Overflow's pnpm classifier (dependency-audit.yml lines 508-622).
QUICK = 'https://registry.npmjs.org/-/npm/v1/security/audits/quick'


def pnpm_http(*statuses):
    message = '. '.join(f'The audit endpoint (at {QUICK}) responded with {status}: '
                        '{"error":"x"}' for status in statuses)
    return json.dumps({'error': {'code': 'ERR_PNPM_AUDIT_BAD_RESPONSE', 'message': message}})


def pnpm_http_printed(status):
    return (f'The audit endpoint ?at https?//registry.npmjs.org/-/npm/v1/security/audits/quick?'
            f' responded with {status}? ??error???x??')


PNPM_NO_LOCKFILE = json.dumps({'error': {
    'code': 'ERR_PNPM_AUDIT_NO_LOCKFILE',
    'message': 'No pnpm-lock.yaml found: Cannot audit a project without a lockfile'}})


def pnpm_advisory(name='lodash', title='Command Injection in lodash', vulnerable='<4.17.21',
                  patched='>=4.17.21', ghsa=LODASH_GHSA, severity='high'):
    return {'findings': [{'version': '4.17.11', 'paths': [f'.>{name}']}], 'module_name': name,
            'severity': severity, 'title': title, 'vulnerable_versions': vulnerable,
            'patched_versions': patched, 'github_advisory_id': ghsa}


def pnpm_report(*advisories):
    return json.dumps({
        'actions': [], 'muted': [], 'metadata': {'vulnerabilities': {'high': len(advisories)}},
        'advisories': {str(1106913 + index): item for index, item in enumerate(advisories)}})


def run_npm(tmp_path, *attempts, workspace=WORKSPACE_UNSET, **inputs):
    inputs.setdefault('ecosystems', 'npm')
    return _run_action(tmp_path, js_plans={'npm': [workspace, *attempts]}, **inputs)


def run_pnpm(tmp_path, *attempts, corepack=INSTALLED, version=VERSION, config=CONFIG, **inputs):
    plans = {'corepack': list(corepack), 'pnpm': [version, config, *attempts]}
    return _run_action(tmp_path, js_plans=plans, ecosystems='pnpm', **inputs)


def calls(run):
    return [line for line in run.sequence if line.split(':')[0] in ('npm', 'pnpm', 'corepack')]


def attempt_lines(run):
    return [line for line in run.stdout.splitlines() if line.startswith('attempt ')]


# --- Validation and step selection (items 1 to 3). ---

@pytest.mark.parametrize('value', ['', ' \n', 'node', 'python python', 'npm npm', 'npm pnpm',
                                   'pnpm\npython\nnpm', 'Python', 'python,npm', 'python\tnpm',
                                   'n?m'])
def test_a_refused_ecosystems_value_fails_before_any_setup(tmp_path, value):
    # A workspace file named npm would let an unquoted glob expand to it.
    run = _run_action(tmp_path, ('requirements.txt', 'npm'), [CLEAN], ecosystems=value)
    assert (run.returncode, run.failed_step, run.sequence) == (1, 0, [])
    assert run.stderr == f"input ecosystems must be one of: python cargo npm pnpm (got '{value}')\n"
    assert set(list(run.outcomes.values())[1:]) == {'skipped'}


@pytest.mark.parametrize('ecosystems, python, node, pnpm', [
    ('python', 'success', 'skipped', 'skipped'), ('npm', 'skipped', 'success', 'skipped'),
    ('pnpm', 'skipped', 'success', 'success'), ('python npm', 'success', 'success', 'skipped'),
    ('pnpm\n python\n', 'success', 'success', 'success')])
def test_each_listed_ecosystem_selects_exactly_its_steps(tmp_path, ecosystems, python, node, pnpm):
    reply = (0, npm_report() if pnpm == 'skipped' else pnpm_report(), '')
    plans = {'npm': [WORKSPACE_UNSET, reply], 'corepack': INSTALLED,
             'pnpm': [VERSION, CONFIG, reply]}
    run = _run_action(tmp_path, ('requirements.txt',), [CLEAN], js_plans=plans,
                      ecosystems=ecosystems)
    assert run.returncode == 0, run.stdout + run.stderr
    assert run.outcomes == {
        'Validate the inputs': 'success', 'Report the vulnerabilities': 'success',
        **dict.fromkeys(('Set up Python', SOURCES_STEP, PIP_STEP), python), 'Set up Node': node,
        'Install pnpm': pnpm, AUDIT_STEP: node, **dict.fromkeys(LATER, 'skipped')}
    audits = ([f'pnpm: {PNPM[5:]}'] if pnpm == 'success'
              else [f'npm: {NPM[4:]}'] if node == 'success' else [])
    assert [line for line in calls(run) if ': audit ' in line] == audits


def test_the_default_sets_up_no_node_and_calls_no_javascript_tool(tmp_path):
    run = _run_action(tmp_path, ('requirements.txt',), [CLEAN])
    assert (run.returncode, run.js_env) == (0, []), run.stderr
    assert [run.outcomes[step] for step in JS_STEPS] == ['skipped'] * 3
    assert run.sequence == ['python: -m pip install -r requirements-pip-audit.txt',
                            'pip-audit: --progress-spinner off --requirement requirements.txt']


def test_without_python_its_inputs_are_not_read(tmp_path):
    run = run_npm(tmp_path, (0, npm_report(), ''), only_binary='bogus', retry_on='bogus')
    assert run.returncode == 0, run.stdout + run.stderr
    (tmp_path / 'listed').mkdir()
    refused = _run_action(tmp_path / 'listed', js_plans={}, ecosystems='npm python',
                          only_binary='bogus')
    assert (refused.returncode, refused.failed_step) == (1, 0)
    assert "input only-binary must be one of: true false (got 'bogus')" in refused.stderr


@pytest.mark.parametrize('python_fails', [False, True])
@pytest.mark.parametrize('npm_fails', [False, True])
def test_the_npm_audit_runs_whatever_the_python_audit_did(tmp_path, python_fails, npm_fails):
    plan = ['1|Found 1 vulnerability' if python_fails else CLEAN]
    reply = ((1, npm_report(npm_entry('lodash', 'high')), '') if npm_fails
             else (0, npm_report(), ''))
    run = _run_action(tmp_path, ('requirements.txt',), plan,
                      js_plans={'npm': [WORKSPACE_UNSET, reply]}, ecosystems='python npm')
    assert run.outcomes[PIP_STEP] == ('failure' if python_fails else 'success')
    assert run.outcomes['Set up Node'] == 'success'
    assert run.outcomes[AUDIT_STEP] == ('failure' if npm_fails else 'success')
    assert calls(run) == [f'npm: {WORKSPACE_GET[4:]}', f'npm: {NPM[4:]}']
    assert (run.returncode != 0) == (python_fails or npm_fails)
    assert run.failed_step == (3 if python_fails else 6 if npm_fails else None)


def test_a_failed_python_audit_still_runs_the_pnpm_audit(tmp_path):
    plans = {'corepack': INSTALLED, 'pnpm': [VERSION, CONFIG, (0, pnpm_report(), '')]}
    run = _run_action(tmp_path, ('requirements.txt',), ['1|Found 1 vulnerability'],
                      js_plans=plans, ecosystems='python pnpm')
    assert (run.returncode, run.failed_step) == (1, 3)
    assert [run.outcomes[step] for step in JS_STEPS] == ['success'] * 3


def test_a_failed_python_setup_skips_pip_audit_and_still_runs_the_npm_audit(tmp_path):
    run = _run_action(tmp_path, ('requirements.txt',), failing_uses=('python',),
                      js_plans={'npm': [WORKSPACE_UNSET, (0, npm_report(), '')]},
                      ecosystems='python npm')
    assert (run.returncode, run.failed_step) == (1, 1)
    assert (run.outcomes[PIP_STEP], run.outcomes[AUDIT_STEP]) == ('skipped', 'success')


@pytest.mark.parametrize('ecosystems', ['npm', 'pnpm'])
def test_a_failed_node_setup_runs_no_javascript_step(tmp_path, ecosystems):
    plans = {'npm': [(0, npm_report(), '')], 'corepack': INSTALLED,
             'pnpm': [VERSION, (0, pnpm_report(), '')]}
    run = _run_action(tmp_path, js_plans=plans, failing_uses=('node',), ecosystems=ecosystems)
    assert (run.returncode, run.failed_step, calls(run)) == (1, 4, [])
    assert [run.outcomes[step] for step in JS_STEPS] == ['failure', 'skipped', 'skipped']


# --- What the audits may run (item 4). ---

def test_corepack_retries_twice_ten_seconds_apart_then_stops_before_pnpm(tmp_path):
    run = run_pnpm(tmp_path, corepack=[(0, '', '')] + [(1, '', 'Internal Error: down\n')] * 3)
    assert (run.returncode, run.failed_step, run.sleeps) == (1, 5, [10, 10])
    assert calls(run) == ['corepack: enable'] + ['corepack: install --global pnpm@12.23.0'] * 3
    assert run.stdout.splitlines() == [
        'corepack install attempt 1 of 3 failed; retrying.',
        'corepack install attempt 2 of 3 failed; retrying.',
        '::error::Installing pnpm (corepack install of the pinned package manager) failed on'
        ' all 3 attempts, so the job stopped before any step that uses pnpm.']
    assert run.outcomes[AUDIT_STEP] == 'skipped'


def test_corepack_installs_the_pnpm_version_input_after_one_retry(tmp_path):
    run = run_pnpm(tmp_path, (0, pnpm_report(), ''),
                   corepack=[(0, '', ''), (1, '', ''), (0, '', '')], pnpm_version='11.0.1')
    assert (run.returncode, run.sleeps) == (0, [10]), run.stdout
    assert calls(run) == ['corepack: enable'] + ['corepack: install --global pnpm@11.0.1'] * 2 + [
        'pnpm: --version', 'pnpm: config get audit --json', 'pnpm: audit --json']


def test_pnpm_version_output_is_filtered_and_its_failure_stops_the_job(tmp_path):
    # pnpm 12.23.0 writes its refusal, quoting package.json, to stderr.
    refusal = f'ERR_PNPM_BAD_PM_VERSION {HOSTILE}\n'
    run = run_pnpm(tmp_path, version=(1, '::warning::out\n', refusal))
    assert (run.returncode, run.failed_step, run.stderr) == (1, 5, '')
    assert run.stdout == '??warning??out\nERR_PNPM_BAD_PM_VERSION x??error??y?0Az\nw? v\n'
    assert run.outcomes[AUDIT_STEP] == 'skipped'


@pytest.mark.parametrize('ecosystems', ['npm', 'pnpm'])
def test_every_javascript_call_carries_its_managers_pins(tmp_path, ecosystems):
    if ecosystems == 'npm':
        run = run_npm(tmp_path, (1, npm_http(503), ''), (0, npm_report(), ''))
        expected = [WORKSPACE_GET, NPM, NPM]
    else:
        run = run_pnpm(tmp_path, (1, pnpm_http(503), ''), (0, pnpm_report(), ''))
        expected = ['corepack enable', 'corepack install --global pnpm@12.23.0',
                    'pnpm --version', 'pnpm config get audit --json', PNPM, PNPM]
    assert (run.returncode, [call for call, _ in run.js_env]) == (0, expected), run.stdout
    for call, pins in run.js_env:
        wanted = NPM_PINS if call.startswith('npm ') else PNPM_PINS
        assert pins.items() >= wanted.items(), call


@pytest.mark.parametrize('ecosystems, files, copied', [
    ('npm', ('package.json', 'package-lock.json'), ['package-lock.json', 'package.json']),
    ('npm', ('npm-shrinkwrap.json',), ['npm-shrinkwrap.json']),
    ('pnpm', ('package.json', 'pnpm-lock.yaml', 'pnpm-workspace.yaml'), ['pnpm-lock.yaml'])])
def test_the_audit_reads_a_copy_of_the_lockfile_and_no_workspace_config(
        tmp_path, ecosystems, files, copied):
    files = {name: f'{name} text\n' for name in files} | {'.npmrc': 'https-proxy=http://x:9\n'}
    expected = {name: f'{name} text\n' for name in copied}
    if ecosystems == 'npm':
        run = run_npm(tmp_path, (0, npm_report(), ''), files=files)
    else:
        run = run_pnpm(tmp_path, (0, pnpm_report(), ''), config=(0, '{"ignore": ["x"]}\n', ''),
                       files=files)
        expected['pnpm-workspace.yaml'] = '{"audit": {"ignore": ["x"]}}\n'
    assert run.returncode == 0, run.stdout
    (scratch,) = run.runner_temp.glob('lockfile-audit.*')
    assert {path.name: path.read_text(encoding='utf-8') for path in scratch.iterdir()} == expected
    for call, pins in run.js_env:
        reads_workspace = call.startswith(('corepack ', 'pnpm --version', 'pnpm config '))
        assert pins['dir'] == ('workspace' if reads_workspace else scratch.name), call


@pytest.mark.parametrize('manager, printed', [
    ('pnpm', ['12.23.0', 'ERR_PNPM_X x??error??y?0Az', 'w? v',
              "pnpm config get audit exited 1: pnpm could not read the workspace's audit settings"
              + NOT_AUDITED]),
    ('npm', ['npm error code ENOWORKSPACES', 'npm error ??error??x?0A',
             'npm config get workspace exited 1: npm refused or failed the workspace check, as it'
             ' does when its configuration names a workspace, which would audit only part of the'
             ' lockfile' + NOT_AUDITED])])
def test_a_failed_settings_read_stops_the_job_before_the_audit(tmp_path, manager, printed):
    run = (run_pnpm(tmp_path, config=(1, '', f'ERR_PNPM_X {HOSTILE}\n')) if manager == 'pnpm' else
           run_npm(tmp_path, workspace=(1, '', 'npm error code ENOWORKSPACES\n'
                                               'npm error ::error::x%0A\n')))
    assert (run.returncode, run.failed_step, run.stdout.splitlines()) == (1, 6, printed)
    assert manager == 'pnpm' or calls(run) == [f'npm: {WORKSPACE_GET[4:]}']


def test_the_reports_stay_out_of_the_workspace(tmp_path):
    run = run_npm(tmp_path, (0, npm_report(), 'npm warn x\n'),
                  files={'audit.json': 'consumer file\n'})
    assert run.returncode == 0, run.stdout
    assert (run.workspace / 'audit.json').read_text(encoding='utf-8') == 'consumer file\n'
    assert not (run.workspace / 'audit.err').exists()
    report = json.loads((run.runner_temp / 'audit.json').read_text(encoding='utf-8'))
    assert report['vulnerabilities'] == {}


# --- npm's verdicts (item 5). ---

NO_FIELD = 'unreadable — the report carried neither an error nor a vulnerabilities field'

NPM_FIRST_ATTEMPT = [
    ((0, npm_report(), ''), CLEAN_LINE), ((0, npm_report(INFO), ''), CLEAN_LINE),
    ((1, npm_report(INFO), ''),
     'unreadable — the report carried no finding of severity low or above but npm exited 1'),
    ((1, NPM_NO_LOCKFILE, 'npm error code ENOLOCK\n'),
     'unreadable — the workspace has no package-lock.json'),
    ((1, '', 'npm error x\n'), 'unreadable — the audit produced no JSON report'),
    ((0, '{"auditReportVersion": 2}', ''), NO_FIELD),
    ((0, 'null', ''), NO_FIELD), ((0, '{"vulnerabilities": []}', ''), NO_FIELD),
    ((1, npm_http(404), ''), f'unreachable — 404 Answer - POST {BULK_PRINTED} - x'),
    ((1, '{"error": {"summary": "", "detail": ""}}', ''),
     'unreachable — the error report gave no reason'),
    ((1, '{"statusCode":403,"message":"ETIMEDOUT","error":{}}', ''), 'unreachable — ETIMEDOUT'),
    ((1, '{"message":["ETIMEDOUT"],"error":{}}', ''), 'unreachable — ETIMEDOUT'),
    ((1, json.dumps({'error': {}, 'message': TRANSPORT[0], 'statusCode': 403}), ''),
     f'unreachable — request to {BULK_PRINTED} failed? reason? ')
] + [((1, json.dumps({'error': {}, 'message': msg}), ''),
      'unreachable — ' + msg.translate(str.maketrans(':,;`', '????')))
     for msg in ('ENOTFOUND_suffix', 'reason: connect econnrefused', 'reason: XECONNREFUSED',
                 'request to x failed, reason: ', 'network timeout at: ', 'Idle timeout reached',
                 *(f'warning: {message}' for message in TRANSPORT),
                 *(message[0].swapcase() + message[1:] for message in TRANSPORT),
                 *(f'request to {BULK} failed, reason: {reason}' for reason in (
                     'certificate has expired', 'unable to verify the first certificate; if the',
                     'CA signature digest algorithm too weak', 'path length constraint exceeded')),
                 f'Invalid response body while trying to fetch {BULK}: invalid json',
                 f'request to {BULK} failed', f'request to {BULK} failed, reason:x',
                 TRANSPORT[0].replace(' failed', ' x failed'), f'{TRANSPORT[1]} x',
                 TRANSPORT[2].replace('for host', 'early'), TRANSPORT[2].replace(BULK, 'x'))]


@pytest.mark.parametrize('message', [
    f'request to {BULK} failed, reason: {reason}' for reason in (
        'connect ECONNREFUSED 127.0.0.1:443', 'getaddrinfo ENOTFOUND certificate', 'socket hang up',
        'getaddrinfo EAI_AGAIN', 'connect ETIMEDOUT', 'read ECONNRESET', 'connect ENETUNREACH',
        'Client network socket disconnected before secure TLS connection was established')
] + [*TRANSPORT, *(message.replace('https:', 'http:') for message in TRANSPORT),
     f'request to {BULK} failed, reason:', 'connect ECONNREFUSED', 'getaddrinfo ENOTFOUND',
     'request to https://registry.npmjs.org/certificate failed, reason: read ECONNRESET'])
def test_npm_retries_connection_failures(tmp_path, message):
    error = json.dumps({'message': message, 'error': {'summary': '', 'detail': ''}})
    run = run_npm(tmp_path, (1, error, ''), (0, npm_report(), ''))
    assert (run.returncode, run.sleeps, len(attempt_lines(run))) == (0, [30], 2)
    filtered = message.translate(str.maketrans(':,`', '???'))
    assert attempt_lines(run)[0] == f'attempt 1 of 3, {NPM} exited 1: transient — {filtered}'


@pytest.mark.parametrize('status, transient', [
    (429, True), (500, True), (503, True), (599, True), (428, False), (430, False),
    (499, False), (600, False), ('503', False)])
def test_npm_retries_only_a_429_or_5xx_status(tmp_path, status, transient):
    run = run_npm(tmp_path, (1, npm_http(status), ''), (0, npm_report(), ''))
    assert (run.returncode, run.sleeps) == ((0, [30]) if transient else (1, [])), run.stdout
    assert len(attempt_lines(run)) == (2 if transient else 1)
    verdict = 'transient — the advisory endpoint answered' if transient else 'unreachable — '
    assert f'exited 1: {verdict}' in attempt_lines(run)[0]


@pytest.mark.parametrize('manager, reply, code, detail', [
    ('npm', (1, npm_http(503), 'npm warn x\n'), 1, 'the advisory endpoint answered 503'),
    ('pnpm', (1, pnpm_http(429), ''), 1, 'the advisory endpoint answered 429'),
    ('npm', ('0@121', '{"cut', 'npm warn x\n'), 124, KILLED),
    ('pnpm', ('0@121', '', ''), 124, KILLED)])
def test_three_transient_attempts_fail(tmp_path, manager, reply, code, detail):
    run = (run_npm if manager == 'npm' else run_pnpm)(tmp_path, *[reply] * 3)
    command = NPM if manager == 'npm' else PNPM
    assert (run.returncode, run.sleeps, run.timeouts) == (1, [30, 30], [120] * 3)
    assert run.stdout.splitlines() == ['12.23.0'] * (manager == 'pnpm') + [
        line for attempt in (1, 2, 3) for line in (
            f'attempt {attempt} of 3, {command} exited {code}: transient — {detail}',
            *reply[2].splitlines())] + [detail + UNAVAILABLE]


def test_without_the_timeout_command_node_kills_a_stalled_attempt(tmp_path, monkeypatch):
    monkeypatch.setattr('_action_harness._TIME_FUNCTIONS',
                        _TIME_FUNCTIONS + 'command() { [ "$*" != "-v timeout" ]; }\n')
    # Node fires a 120-second timer after 10 seconds and any other at once.
    (tmp_path / 'timers.mjs').write_text(
        'globalThis.setTimeout = ((t) => (f, ms) => t(f, ms === 120e3 ? 1e4 : 0))(setTimeout);\n')
    monkeypatch.setenv('NODE_OPTIONS', f'--import={(tmp_path / "timers.mjs").as_uri()}')
    run = run_npm(tmp_path, ('hang', '', ''), (1, npm_http(503), ''), (0, npm_report(), ''))
    assert (run.returncode, run.sleeps, run.timeouts) == (0, [30, 30], []), run.stdout
    assert f'exited 124: transient — {KILLED}\nattempt 2 of 3, {NPM} exited 1:' in run.stdout


# --- pnpm's verdicts (item 5), and both managers' first-attempt endings. ---

PNPM_NO_FIELD = 'unreadable — the report carried neither an error nor an advisories field'
PNPM_FIRST_ATTEMPT = [
    ((0, pnpm_report(), ''), CLEAN_LINE),
    ((1, pnpm_report(), ''),
     'unreadable — the report carried an empty advisories map but pnpm exited 1'),
    ((1, PNPM_NO_LOCKFILE, ''), 'unreadable — the workspace has no pnpm-lock.yaml'),
    ((1, '', ' ERROR  Unknown option\n'), 'unreadable — the audit produced no JSON report'),
    *(((0, text, ''), PNPM_NO_FIELD) for text in ('{"actions": []}', '{"advisories": []}')),
    ((1, pnpm_http(404), ''), f'unreachable — {pnpm_http_printed(404)}'),
    ((1, pnpm_http(503, 403), ''),
     f'unreachable — {pnpm_http_printed(503)}. {pnpm_http_printed(403)}'),
    ((1, pnpm_http(600), ''), f'unreachable — {pnpm_http_printed(600)}'),
    ((1, pnpm_http(5031), ''), f'unreachable — {pnpm_http_printed(5031)}'),
    ((1, '{"error": {"code": "ERR_PNPM_X"}}', ''), 'unreachable — the error report gave no reason'),
    ((1, json.dumps({'error': {'code': 'ECONNREFUSED', 'message': 'connect ECONNREFUSED'}}), ''),
     'unreachable — connect ECONNREFUSED')]


@pytest.mark.parametrize('manager, reply, line', [('npm', *row) for row in NPM_FIRST_ATTEMPT]
                         + [('pnpm', *row) for row in PNPM_FIRST_ATTEMPT])
def test_verdicts_that_end_on_the_first_attempt(tmp_path, manager, reply, line):
    run = (run_npm if manager == 'npm' else run_pnpm)(tmp_path, reply)
    printed = ['12.23.0'] * (manager == 'pnpm') + [
        f"attempt 1 of 3, {NPM if manager == 'npm' else PNPM} exited {reply[0]}: {line}"]
    if not line.startswith('clean'):
        printed += [*reply[2].splitlines(), line.split(' — ', 1)[1] + NOT_AUDITED]
    assert run.stdout.splitlines() == printed
    assert (run.returncode, run.sleeps) == (0 if line.startswith('clean') else 1, [])


@pytest.mark.parametrize('statuses', [(503,), (429,), (503, 429), (500, 599)])
def test_pnpm_retries_when_every_status_is_429_or_5xx(tmp_path, statuses):
    run = run_pnpm(tmp_path, (1, pnpm_http(*statuses), ''), (0, pnpm_report(), ''))
    assert (run.returncode, run.sleeps) == (0, [30]), run.stdout
    answered = ' and '.join(map(str, statuses))
    assert attempt_lines(run)[0] == (
        f'attempt 1 of 3, {PNPM} exited 1: transient — the advisory endpoint answered {answered}')


QS = npm_entry('qs', 'low', 'Prototype Pollution in qs', '>=6.0.0 <6.2.4', 'GHSA-gqgv-6jq5-jjj9')
MINIMIST = pnpm_advisory('minimist', 'Prototype Pollution', '<1.2.6', '>=1.2.6',
                         'GHSA-vh95-rmgr-6w4m')


# Each advisory is listed and counted (one in the singular) and wins over exit 0 and a kill (124).
@pytest.mark.parametrize('manager, report, code, printed', [
    ('npm', npm_report(npm_entry('lodash', 'high'), QS, {
        'name': 'app', 'severity': 'high', 'via': ['lodash'], 'range': '*'}, INFO), 0,
     ['3 vulnerable packages of severity low or above', f'  {LODASH}) {LODASH_GHSA}',
      '  qs low: Prototype Pollution in qs (vulnerable >=6.0.0 <6.2.4) GHSA-gqgv-6jq5-jjj9']),
    *(('npm', npm_report(npm_entry('lodash', 'high')), code,
       ['1 vulnerable package of severity low or above', f'  {LODASH}) {LODASH_GHSA}'])
      for code in (1, 124)),
    ('pnpm', pnpm_report(pnpm_advisory(), MINIMIST, None), 0,
     ['3 advisory findings', f'  {LODASH}, patched >=4.17.21) {LODASH_GHSA}',
      '  minimist high: Prototype Pollution (vulnerable <1.2.6, patched >=1.2.6)'
      ' GHSA-vh95-rmgr-6w4m']),
    ('pnpm', pnpm_report(pnpm_advisory()), 1,
     ['1 advisory finding', f'  {LODASH}, patched >=4.17.21) {LODASH_GHSA}'])])
def test_advisories_are_listed_and_counted(tmp_path, manager, report, code, printed):
    run = (run_npm if manager == 'npm' else run_pnpm)(tmp_path, (code, report, ''))
    command = NPM if manager == 'npm' else PNPM
    assert run.stdout.splitlines() == ['12.23.0'] * (manager == 'pnpm') + [
        f'attempt 1 of 3, {command} exited {code}: advisories — {printed[0]}', *printed[1:]]
    assert (run.returncode, run.sleeps) == (1, [])


# --- The output filter (item 6). ---

def test_npm_prints_lockfile_and_manager_text_only_through_the_filter(tmp_path):
    hostile = npm_entry(HOSTILE, 'high::%0A', HOSTILE + ' \U0001f600', '>=4.0.0:<4.17.21',
                        'GHSA-a:b%0A')
    readable = npm_entry('lodash', 'high', 'ok', '>=4.0.0 <4.17.21 || 5.x', LODASH_GHSA)
    run = run_npm(tmp_path, (1, npm_report(hostile, readable), ''))
    assert run.stdout.splitlines()[1:] == [
        f'  {HOSTILE_PRINTED} high???0A: {HOSTILE_PRINTED} ? (vulnerable ??4.0.0??4.17.21)'
        ' GHSA-a?b?0A',
        f'  lodash high: ok (vulnerable >=4.0.0 <4.17.21 || 5.x) {LODASH_GHSA}']
    (tmp_path / 'retried').mkdir()
    summary = json.dumps({'error': {'summary': HOSTILE.replace('\n', '')}})
    retried = run_npm(tmp_path / 'retried',
                      (1, npm_http(503), f'npm warn {HOSTILE}\n::error::raw\n'), (1, summary, ''))
    assert retried.stdout.splitlines() == [
        f'attempt 1 of 3, {NPM} exited 1: transient — the advisory endpoint answered 503',
        'npm warn x??error??y?0Az', 'w? v', '??error??raw',
        f'attempt 2 of 3, {NPM} exited 1: unreachable — x??error??y?0Azw? v',
        'x??error??y?0Azw? v' + NOT_AUDITED]
    assert not [line for line in run.stdout.splitlines() if line.startswith('::')]


def test_pnpm_prints_lockfile_text_only_through_the_filter(tmp_path):
    hostile = pnpm_advisory(HOSTILE, HOSTILE, '<1.0.0:', '>=1.0.0\n', 'GHSA-x:y', 'high::%0A')
    run = run_pnpm(tmp_path, (1, pnpm_report(hostile, pnpm_advisory()), ''))
    assert run.stdout.splitlines() == [
        '12.23.0', f'attempt 1 of 3, {PNPM} exited 1: advisories — 2 advisory findings',
        f'  {HOSTILE_PRINTED} high???0A: {HOSTILE_PRINTED} (vulnerable ?1.0.0?, patched ??1.0.0?)'
        ' GHSA-x?y',
        f'  {LODASH}, patched >=4.17.21) {LODASH_GHSA}']
