"""The action's retry classes and schedules, run through its own run: text."""
import pytest
from _action_harness import CLEAN, _audited, _run_action


PR_GATE = ('requirements-pip-audit.txt', 'requirements-test.txt', 'requirements-zizmor.txt')
CLEAN_PEER = ('requirements-a-retry.txt', 'requirements-b-clean.txt')
NONE_FOUND = '0|No vulnerabilities found'


# Each manifest is audited alone, in glob order: a finding fails the step after
# the later manifests, a retry reruns only the failing one in place, and each
# attempt's capture starts empty, so an exhaustion prints only the last; a retry, its last 5 lines.
@pytest.mark.parametrize('plan, files, status, audited, sleeps, stream, shown, hidden', [
    ([NONE_FOUND] * 3, PR_GATE, 0, list(PR_GATE), [], 'stdout', ['No vulnerabilities found'], ''),
    (['1|Found 2 vulnerabilities', NONE_FOUND], ('requirements-a-findings.txt', CLEAN_PEER[1]), 1,
     ['requirements-a-findings.txt', CLEAN_PEER[1]], [], 'stderr',
     ['pip-audit reported findings:\nFound 2 vulnerabilities'], ''),
    (['1|err line 0\\nline 1\\nline 2\\nline 3\\nline 4\\nline 5\\nConnection reset by peer',
      NONE_FOUND, NONE_FOUND], CLEAN_PEER, 0, [CLEAN_PEER[0], *CLEAN_PEER], [15], 'stdout',
     ['attempt 1: transport/service failure, retrying\nline 2\nline 3\nline 4\nline 5\n'
      'Connection reset by peer\n'], 'line 1'),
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


def cases(modes, outcome, *messages):
    return [(mode, message, outcome) for mode in modes for message in messages]


ALL_MODES = ('transport-and-service', 'transport', 'index')
CLASS_ROWS = [
    *cases(ALL_MODES, RETRY,
           'CONNECTION ABORTED.', 'Connection RESET by peer', 'connection Error', 'READ TIMED OUT.',
           'Temporary Failure In Name Resolution', 'HTTPSConnectionPool: (CONNECT TIMEOUT=15)',
           'NewConnectionError: Failed To Establish A New Connection',
           "failed to resolve 'pypi.org' ([Errno -3] no address)",
           *(case(f"Could not connect to {service}'s vulnerability feed")
             for service in ('PyPI', 'OSV') for case in (str.upper, str.lower)),
           "ERROR:pip_audit._cli:Failed to upgrade `pip`: ['python', '-m', 'pip', 'install']",
           'requests.exceptions.SSLError: SSLError(SSLEOFError(8, EOF occurred))'),
    *cases(ALL_MODES, FINDING,
           "failed to resolve 'pypi.org'", "failed to resolve x errno", "failed to resolve x ([x",
           'failed to establish a new', 'establish a new connection', 'connect timeout=15',
           '(connect timeout)', 'timeout=15', 'Could not connect to PyPI', 'Failed to upgrade pipx',
           'Found 1 known vulnerability', 'could not upgrade `pip`', 'Failed to upgrade `pip',
           'SSLEOFError: EOF occurred', 'EOFError(8)', "Could not connect to PyPI's feed",
           'Could not connect to the vulnerability feed', "connect to PyPI's vulnerability feed",
           'Found 1 known vulnerability in 1 package\\nx 1.0 ID 2.0 Connection reset by peer',
           'Found 2 known vulnerabilities, ignored 1 in 1 package\\nx 1.0 ID 404 Client Error: x'),
    # A call that found nothing but ignored advisories can precede one that failed.
    *cases(ALL_MODES, RETRY, 'No known vulnerabilities found, 1 ignored\\nRead timed out'),
    *cases(('transport-and-service', 'transport'), FINDING, "Failed to upgrade 'pip'"),
    *cases(('transport-and-service',), RETRY,
           'requests.exceptions.sslerror: bad handshake', 'SSLError: at the start of a line',
           'the request failed: ssl.SSLError: after a space', '500 SERVER ERROR: oops',
           '502 bad gateway', '503 SERVICE UNAVAILABLE', '503 Service Unavailable',
           '504 gateway timeout', '429 CLIENT ERROR: slow down', '429 too many requests',
           '429 Too Many Requests', 'serviceerror: no answer', 'raised ServiceError: after a space',
           'PIP_AUDIT._SERVICE.INTERFACE.SERVICEERROR: down',
           '403 Client Error: Forbidden\\n429 Too Many Requests',
           'pip_audit._service.interface.ServiceError: the vulnerability service is unavailable'),
    *cases(('transport-and-service',), FINDING,
           'foo-SSLError: after a hyphen', 'xServiceError: inside a word'),
    *cases(('transport-and-service',), CLIENT_ERROR, '404 client error: not found',
           '404 Client Error: Not Found for url: https://pypi.org/simple/x/'),
    *cases(('transport-and-service', 'index'), CLIENT_ERROR,
           '404 Client Error: Not Found\\nConnection reset by peer'),
    ('transport', '404 Client Error: Not Found\\nConnection reset by peer', RETRY),
    *cases(('transport',), FINDING, '503 Service Unavailable', '429 Too Many Requests',
           '404 Client Error: Not Found', 'ssl.SSLError: bad handshake',
           'requests.exceptions.SSLError: CERTIFICATE_VERIFY_FAILED'),
    *cases(('transport', 'index'), FINDING, 'pip_audit._service.interface.ServiceError: down'),
    *cases(('index',), RETRY,
           'SSLERROR(bad handshake)', 'connection ABORT', "WARNING: Failed To Upgrade 'pip'",
           '500 server error', '502 BAD GATEWAY', '503 service unavailable', '504 GATEWAY TIMEOUT',
           '429 CLIENT ERROR', '429 too many requests', '403 Client Error: 429 Too Many Requests'),
    ('index', '403 Client Error: Forbidden\\n429 Too Many Requests', CLIENT_ERROR),
    ('index', '404 client error: lower case is no 4xx line', FINDING),
]


@pytest.mark.parametrize('retry_on, output, outcome', CLASS_ROWS)
def test_each_retry_class_sorts_each_failure(tmp_path, retry_on, output, outcome):
    run = _run_action(tmp_path, ('requirements.txt',), [f'1|{output}', CLEAN], retry_on=retry_on)
    if outcome == RETRY:
        assert run.returncode == 0, run.stderr
        assert (len(run.audits), run.sleeps) == (2, [15])
        return
    shown = output.replace('\\n', '\n')
    assert run.returncode == 1
    assert f'{MESSAGES[outcome]}\n{shown}\n' in run.stderr
    assert (len(run.audits), run.sleeps) == (1, [])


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
