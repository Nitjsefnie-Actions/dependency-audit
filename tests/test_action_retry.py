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
