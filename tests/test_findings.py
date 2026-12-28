"""The report of a run's vulnerabilities and the issues it files, through the action's run: text."""
import json

import pytest
from _action_harness import CLEAN, _audited, _requirements, _run_action
from _service import Service
from test_action_javascript import WORKSPACE_UNSET, npm_entry, npm_report

FILE_STEP, PYTHON_STEP = 'File an issue for each vulnerability', 'Set up Python for the report'
MAIN = {'ref': 'refs/heads/main', 'repository': {'default_branch': 'main'}}
CVE_1 = ('PYSEC-2021-66', ['CVE-2020-28493', 'GHSA-g3rq-g295-4j3m'], 'ReDoS in @jinja <b>',
         ['2.11.3', '3.1.3'])
BOTH = {'requirements-a.txt': 'x\n', 'requirements-b.txt': 'x\n'}


def pip(*vulns, name='jinja2', version='2.10'):
    return '1|json ' + json.dumps({'dependencies': [
        {'name': name, 'version': version, 'vulns': [
            {'id': id_, 'aliases': aliases, 'description': text, 'fix_versions': fixed}
            for id_, aliases, text, fixed in vulns]},
        {'name': 'local', 'skip_reason': 'not on PyPI'}], 'fixes': []})


def run_main(tmp_path, *plan, files=('requirements.txt',), event=None, **kwargs):
    return _run_action(tmp_path, files, plan, event=event or MAIN, **kwargs)


def issue(number, title, body: str | None = '', **more):
    return {'number': number, 'title': title, 'body': body, **more}


def test_each_vulnerability_is_reported_and_filed_once_with_all_that_bring_it_in(tmp_path):
    again = ('GHSA-g3rq-g295-4j3m', ['CVE-2020-28493'], 'ReDoS in the urlize filter of Jinja', [])
    other = ('PYSEC-2019-217', ['CVE-2019-10906'], '  Sandbox\n escape ', ['2.10.1'])
    run = run_main(tmp_path, pip(CVE_1), pip(again, other), files=BOTH)
    # A finding ends no other manifest's audit, and pip-audit's table is printed.
    assert (run.returncode, _audited(run)) == (1, list(BOTH)), run.stderr
    assert ('Name   Version ID            Fix Versions\n------ ------- ------------- ------------\n'
            'jinja2 2.10    PYSEC-2021-66 2.11.3,3.1.3\n') in run.stderr
    assert 'Name  Skip Reason\n----- -----------\nlocal not on PyPI\n' in run.stderr
    assert run.report.splitlines() == [
        '2 known vulnerabilities:', 'CVE-2019-10906 (PYSEC-2019-217): Sandbox escape',
        '  jinja2 2.10 in requirements-b.txt: first fixed in 2.10.1',
        'CVE-2020-28493 (GHSA-g3rq-g295-4j3m, PYSEC-2021-66): ReDoS in @jinja ?b?',
        '  jinja2 2.10 in requirements-a.txt, requirements-b.txt: first fixed in 2.11.3',
        'filed issue 100 for CVE-2019-10906', 'filed issue 101 for CVE-2020-28493']
    assert [write[:2] for write in run.service.writes] == [('POST', '')] * 2
    assert run.service.tokens == {'Bearer job-token'}
    assert run.service.writes[1][2] == {
        'title': 'jinja2 is affected by CVE-2020-28493', 'body': '''## Description

ReDoS in &#64;jinja &lt;b&gt;

- `jinja2` 2.10, brought in by `requirements-a.txt`, `requirements-b.txt`: first fixed in 2.11.3

Identifiers: CVE-2020-28493, GHSA-g3rq-g295-4j3m, PYSEC-2021-66

## Expected Behavior

The files above bring in no affected version, or the audit excepts the advisory with the reason.

## Discovered During

The dependency audit of https://github.com/o/r/actions/runs/7
'''}


GHSA = 'GHSA-35jh-r3h4-6jhm'
OSV = {GHSA: {'aliases': ['CVE-2021-23337'], 'affected': [
    {'package': {'name': name}, 'ranges': [{'type': 'SEMVER', 'events': [
        {'introduced': '0'}, {'fixed': fixed}]}]}
    for name, fixed in (('lodash-es', '4.17.12'), ('lodash', '4.17.21'))]}}


@pytest.mark.parametrize('event_name, event, filed', [
    ('push', MAIN, True), ('schedule', {}, True), ('workflow_dispatch', MAIN, True),
    ('push', {**MAIN, 'ref': 'refs/heads/topic'}, False),
    ('push', {**MAIN, 'ref': 'refs/tags/main'}, False), ('pull_request_target', MAIN, False),
    ('pull_request', {**MAIN, 'ref': 'refs/pull/1/merge'}, False),
    ('merge_group', {**MAIN, 'ref': 'refs/heads/gh-readonly-queue/main/x'}, False)])
def test_an_npm_finding_gets_its_cve_everywhere_and_its_issue_on_the_default_branch(
        tmp_path, event_name, event, filed):
    entry = npm_entry('lodash', 'high', vulnerable='>=4.0.0 <4.17.21')
    entry['nodes'] = ['node_modules/a/node_modules/lodash', 'node_modules/lodash']
    lock = {'packages': {name: {'version': version} for name, version in zip(
        entry['nodes'], ('4.17.21', '4.17.9'))}}
    run = run_main(tmp_path, files={'package-lock.json': json.dumps(lock)}, ecosystems='npm',
                   js_plans={'npm': [WORKSPACE_UNSET, (1, npm_report(entry), '')]},
                   event=event, event_name=event_name, service=Service(OSV))
    assert run.returncode == 1 and run.outcomes[PYTHON_STEP] == 'success'
    assert run.report.splitlines()[:3] == [
        '1 known vulnerability:', f'CVE-2021-23337 ({GHSA}): Command Injection in lodash',
        '  lodash 4.17.9 in package-lock.json: first fixed in 4.17.21']
    assert run.outcomes[FILE_STEP] == ('success' if filed else 'skipped')
    assert (len(run.service.writes), run.service.tokens) == (
        (1, {'Bearer job-token'}) if filed else (0, set()))


def test_filing_can_be_turned_off(tmp_path):
    run = run_main(tmp_path, pip(CVE_1), file_issues='false')
    assert 'CVE-2020-28493' in run.report and run.outcomes[FILE_STEP] == 'skipped'


@pytest.mark.parametrize('issues, status', [
    ([issue(1, 'x'), issue(2, 'y'), issue(3, 'Upgrade for cve-2020-28493, please')], 'has issue 3'),
    ([issue(4, 'jinja2', 'text\nIdentifiers: GHSA-g3rq-g295-4j3m\n')], 'has issue 4'),
    ([issue(5, 'CVE-2020-284930', 'See CVE-2020-28493.'), issue(6, 'x', None),
      issue(7, 'CVE-2020-28493', pull_request={})], None)])
def test_only_an_open_issue_under_one_of_its_identifiers_keeps_a_vulnerability_unfiled(
        tmp_path, issues, status):
    run = run_main(tmp_path, pip(CVE_1), service=Service(issues=issues))
    assert len(run.service.writes) == (0 if status else 1)
    assert status is None or f'CVE-2020-28493 {status}\n' in run.report


def test_of_two_runs_that_file_at_once_the_later_issue_closes(tmp_path):
    twin = issue(50, 'jinja2 is affected by CVE-2020-28493')
    run = run_main(tmp_path, pip(CVE_1), service=Service(beside=[twin]))
    assert run.service.writes[1:] == [
        ('POST', '/101/comments', {'body': 'Duplicate of #50'}),
        ('PATCH', '/101', {'state': 'closed', 'state_reason': 'not_planned'})]


def test_a_vulnerability_without_a_cve_says_so_and_an_unanswered_look_up_files_nothing(tmp_path):
    plan = pip(('PYSEC-2026-1', [], 'N/A', []))
    (tmp_path / 'down').mkdir()
    run = run_main(tmp_path, plan)
    assert run.report.splitlines()[1:] == [
        'no CVE assigned (PYSEC-2026-1): no description',
        '  jinja2 2.10 in requirements.txt: no release fixes it',
        'filed issue 100 for PYSEC-2026-1']
    run = run_main(tmp_path / 'down', plan, service=Service(503))
    assert 'CVE unknown? as api.osv.dev did not answer (PYSEC-2026-1)' in run.report
    assert '::warning::No issue was filed for 1 of the 1 vulnerabilities' in run.report
    assert run.returncode == 1 and run.service.writes == []


@pytest.mark.parametrize('refuse, writes, warning', [
    ({'POST': [403]}, 0, 'lacks the permission issues: write'),
    ({'GET': [404]}, 0, 'lacks the permission issues: write'),
    ({'POST': [500]}, 0, 'GitHub answered 500'), ({'POST': [429]}, 1, ''), ({'GET': [502]}, 1, '')])
def test_a_refused_filing_is_a_warning_and_a_rate_limit_is_waited_out(
        tmp_path, refuse, writes, warning):
    run = run_main(tmp_path, pip(CVE_1), service=Service(refuse=refuse))
    assert (run.returncode, len(run.service.writes)) == (1, writes)
    assert ('::warning::' in run.report) == bool(warning) and warning in run.report
    assert run.outcomes[FILE_STEP] == 'success'


@pytest.mark.parametrize('plan', [[CLEAN], ['1|Connection reset by peer'] * 3, ['1|No matching']])
def test_what_is_no_vulnerability_files_nothing(tmp_path, plan):
    run = run_main(tmp_path, *plan)
    assert (run.report, run.outcomes[FILE_STEP], run.service.tokens) == ('', 'skipped', set())


def test_a_format_that_audit_options_ask_for_is_printed_as_it_is(tmp_path):
    run = run_main(tmp_path, '1|json | jinja2 | 2.10 |')
    assert '\n| jinja2 | 2.10 |\n' in run.stderr and (run.returncode, run.report) == (1, '')


def test_a_local_version_pair_and_the_project_name_the_file_that_brings_a_package_in(tmp_path):
    files = {'pyproject.toml': '[project]\nname = "x"\n', 'requirements.txt': 'x\n',
             'local.txt': 'pytest @ https://x.invalid/pytest-9.2.0+a-py3-none-any.whl\n'}
    run = run_main(tmp_path, pip(CVE_1), CLEAN, CLEAN, pip(CVE_1), files=files, project='true',
                   local_version_manifest='local.txt', manifests='requirements.txt')
    assert _requirements(run.audits[3])[0].endswith('dependency-audit-local-version.txt')
    assert '  jinja2 2.10 in pyproject.toml, local.txt: ' in run.report
