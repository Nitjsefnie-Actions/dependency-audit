"""The action's retry classes and schedules, run through its own run: text."""
import pytest
from _action_harness import CLEAN, _audited, _run_action


# --- The first table's cases, moved over from pr-gate's audit.yml tests. ---

PR_GATE = ('requirements-pip-audit.txt', 'requirements-test.txt', 'requirements-zizmor.txt')
CLEAN_PEER = ('requirements-a-retry.txt', 'requirements-b-clean.txt')
NONE_FOUND = '0|No vulnerabilities found'


# Each manifest is audited alone, in glob order: a finding ends the step before
# any later manifest, a retry reruns only the failing one in place, and each
# attempt's capture starts empty, so an exhaustion prints only the last.
@pytest.mark.parametrize('plan, files, status, audited, sleeps, stream, shown, hidden', [
    ([NONE_FOUND] * 3, PR_GATE, 0, list(PR_GATE), [], 'stdout', ['No vulnerabilities found'], ''),
    (['1|Found 2 vulnerabilities'], ('requirements-a-findings.txt', CLEAN_PEER[1]), 1,
     ['requirements-a-findings.txt'], [], 'stderr',
     ['pip-audit reported findings:\nFound 2 vulnerabilities'], ''),
    (['1|err Connection reset by peer', NONE_FOUND, NONE_FOUND], CLEAN_PEER, 0,
     [CLEAN_PEER[0], *CLEAN_PEER], [15], 'stdout',
     ['attempt 1: transport/service failure, retrying\nConnection reset by peer'], ''),
    ([f'1|Connection reset by peer {n}' for n in (1, 2, 3)], ('requirements-test.txt',), 1,
     ['requirements-test.txt'] * 3, [15, 30, 45], 'stderr',
     ['pip-audit exhausted 3 attempts on requirements-test.txt after a transport/service'
      ' failure:\nConnection reset by peer 3\n'], 'peer 1'),
    ([], (), 1, [], [], 'stderr', ['requirements*.txt', 'nothing to audit'], '')])
def test_the_pr_gate_audit_step_cases(tmp_path, plan, files, status, audited, sleeps, stream,
                                      shown, hidden):
    run = _run_action(tmp_path, files, plan)
    assert (run.returncode, _audited(run), run.sleeps) == (status, audited, sleeps), run.stderr
    assert all(argv[:2] == ['--progress-spinner', 'off'] for argv in run.audits)
    printed = getattr(run, stream)
    assert all(text in printed for text in shown) and not (hidden and hidden in printed)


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
    ('transport-and-service', '503 Service Unavailable', RETRY),
    ('transport-and-service', '504 gateway timeout', RETRY),
    ('transport-and-service', '429 CLIENT ERROR: slow down', RETRY),
    ('transport-and-service', '429 too many requests', RETRY),
    ('transport-and-service', '429 Too Many Requests', RETRY),
    ('transport-and-service', 'serviceerror: no answer', RETRY),
    ('transport-and-service', 'PIP_AUDIT._SERVICE.INTERFACE.SERVICEERROR: down', RETRY),
    ('transport-and-service', 'the audit raised ServiceError: after a space', RETRY),
    ('transport-and-service', 'pip_audit._service.interface.ServiceError: the vulnerability'
     ' service is unavailable', RETRY),
    ('transport-and-service', 'xServiceError: inside a word', FINDING),
    ('transport-and-service', '404 client error: not found', CLIENT_ERROR),
    ('transport-and-service', '404 Client Error: Not Found for url: https://pypi.org/simple/x/',
     CLIENT_ERROR),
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

# An attempt still running at 45 seconds is killed and retried; pauses double
# from 5 seconds, measured from the first attempt, within 75; a finding ends it.
@pytest.mark.parametrize('plan, status, attempts, sleeps, stream, shown', [
    (['hang|partial output', CLEAN], 0, 2, [5], 'stdout',
     'attempt 1: transport/service failure, retrying'),
    (['hang|', 'hang|', CLEAN], 1, 2, [5], 'stderr',
     'pip-audit exhausted 2 attempts on requirements.txt'),
    (['1|Connection reset by peer'] * 6, 1, 5, [5, 10, 20, 40], 'stderr',
     'pip-audit exhausted 5 attempts on requirements.txt after a transport/service failure:'),
    (['1@31|Connection reset by peer'] * 3, 1, 2, [5], 'stderr', 'pip-audit exhausted 2'),
    (['1|Found 1 known vulnerability'], 1, 1, [], 'stderr', 'pip-audit reported findings:')])
def test_window_kills_at_45_seconds_and_retries_within_75(
        tmp_path, plan, status, attempts, sleeps, stream, shown):
    run = _run_action(tmp_path, ('requirements.txt',), plan, audit_retry='window')
    assert (run.returncode, len(run.audits), run.sleeps) == (status, attempts, sleeps)
    assert run.timeouts == [45] * attempts and shown in getattr(run, stream)
