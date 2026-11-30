"""The action's retry classes and schedules, run through its own run: text."""
import pytest
from _action_harness import CLEAN, _audited_manifests, _run_action, _run_audit_step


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


# --- Retry classes (rule 9). ---

RETRY, CLIENT_ERROR, FINDING = 'retried', 'non-retryable 4xx', 'findings'
MESSAGES = {CLIENT_ERROR: 'pip-audit failed with a non-retryable 4xx client error:',
            FINDING: 'pip-audit reported findings:'}

# Each alternative of each class's patterns, written in a case other than the
# pattern's where the class matches case-insensitively, beside near misses for
# every anchor and rows for the 4xx check's order, scope and case.
CLASS_ROWS = [
    ('transport-and-service', 'CONNECTION ABORTED.', RETRY),
    ('transport-and-service', 'Connection RESET by peer', RETRY),
    ('transport-and-service', 'connection Error', RETRY),
    ('transport-and-service', 'READ TIMED OUT.', RETRY),
    ('transport-and-service', 'Temporary Failure In Name Resolution', RETRY),
    ('transport-and-service', "COULD NOT CONNECT TO PYPI'S VULNERABILITY FEED", RETRY),
    ('transport-and-service', "could not connect to osv's vulnerability feed", RETRY),
    ('transport-and-service', 'Could not connect to PyPI', FINDING),
    ('transport-and-service', 'requests.exceptions.sslerror: bad handshake', RETRY),
    ('transport-and-service', 'SSLError: at the start of a line', RETRY),
    ('transport-and-service', 'the request failed: ssl.SSLError: after a space', RETRY),
    ('transport-and-service', 'foo-SSLError: after a hyphen', FINDING),
    ('transport-and-service', '500 SERVER ERROR: oops', RETRY),
    ('transport-and-service', '502 bad gateway', RETRY),
    ('transport-and-service', '503 SERVICE UNAVAILABLE', RETRY),
    ('transport-and-service', '504 gateway timeout', RETRY),
    ('transport-and-service', '429 CLIENT ERROR: slow down', RETRY),
    ('transport-and-service', '429 too many requests', RETRY),
    ('transport-and-service', 'serviceerror: no answer', RETRY),
    ('transport-and-service', 'PIP_AUDIT._SERVICE.INTERFACE.SERVICEERROR: down', RETRY),
    ('transport-and-service', 'the audit raised ServiceError: after a space', RETRY),
    ('transport-and-service', 'xServiceError: inside a word', FINDING),
    ('transport-and-service', '404 client error: not found', CLIENT_ERROR),
    ('transport-and-service', '404 Client Error: Not Found\\nConnection reset by peer',
     CLIENT_ERROR),
    ('transport-and-service', '403 Client Error: Forbidden\\n429 Too Many Requests', RETRY),
    ('transport-and-service', 'Found 1 known vulnerability', FINDING),
    ('transport', 'CONNECTION ABORTED.', RETRY),
    ('transport', 'Connection RESET by peer', RETRY),
    ('transport', 'connection Error', RETRY),
    ('transport', 'READ TIMED OUT.', RETRY),
    ('transport', 'temporary failure IN NAME RESOLUTION', RETRY),
    ('transport', '404 Client Error: Not Found\\nConnection reset by peer', RETRY),
    ('transport', '503 Service Unavailable', FINDING),
    ('transport', '429 Too Many Requests', FINDING),
    ('transport', '404 Client Error: Not Found', FINDING),
    ('transport', 'pip_audit._service.interface.ServiceError: down', FINDING),
    ('transport', 'ssl.SSLError: bad handshake', FINDING),
    ('index', 'SSLERROR(bad handshake)', RETRY),
    ('index', "COULD NOT CONNECT TO OSV'S VULNERABILITY FEED", RETRY),
    ('index', "could not connect to pypi's vulnerability feed", RETRY),
    ('index', 'connection ABORT', RETRY),
    ('index', 'Connection Aborted.', RETRY),
    ('index', 'CONNECTION RESET', RETRY),
    ('index', 'connection error', RETRY),
    ('index', 'Failed To Establish A New Connection', RETRY),
    ('index', "failed to resolve 'pypi.org' ([Errno -3] no address)", RETRY),
    ('index', "failed to resolve 'pypi.org'", FINDING),
    ('index', 'HTTPSConnectionPool: (CONNECT TIMEOUT=15)', RETRY),
    ('index', "WARNING: Failed To Upgrade 'pip'", RETRY),
    ('index', 'READ TIMED OUT', RETRY),
    ('index', 'Temporary Failure In Name Resolution', RETRY),
    ('index', '500 server error', RETRY),
    ('index', '502 BAD GATEWAY', RETRY),
    ('index', '503 service unavailable', RETRY),
    ('index', '504 GATEWAY TIMEOUT', RETRY),
    ('index', '429 CLIENT ERROR', RETRY),
    ('index', '429 too many requests', RETRY),
    ('index', '403 Client Error: 429 Too Many Requests', RETRY),
    ('index', '403 Client Error: Forbidden\\n429 Too Many Requests', CLIENT_ERROR),
    ('index', '404 Client Error: Not Found\\nConnection reset by peer', CLIENT_ERROR),
    ('index', '404 client error: lower case is no 4xx line', FINDING),
    ('index', 'pip_audit._service.interface.ServiceError: down', FINDING),
    ('index', 'Found 1 known vulnerability', FINDING),
]


@pytest.mark.parametrize('retry_on, output, outcome', CLASS_ROWS)
def test_each_retry_class_sorts_each_failure(tmp_path, retry_on, output, outcome):
    run = _run_action(tmp_path, ('requirements.txt',), [f'1|{output}', CLEAN],
                      retry_on=retry_on)
    if outcome == RETRY:
        assert run.returncode == 0, run.stderr
        assert (len(run.audits), run.sleeps) == (2, [15])
        return
    shown = output.replace('\\n', '\n')
    assert run.returncode == 1
    assert f'{MESSAGES[outcome]}\n{shown}\n' in run.stderr
    assert (len(run.audits), run.sleeps) == (1, [])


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
