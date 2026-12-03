"""The extra audit against the base branch's sources, run through the action's own run: text."""
import http.server
import os
import shlex
import threading

import pytest
from _action_harness import CLEAN, INSTALLED, _run_action

PR = {'pull_request': {'base': {'ref': 'main', 'sha': 'stale', 'repo': {'full_name': 'o/r'}}}}
PIN = 'botocore==1.29.0\n'
PIP_AUDIT = {'requirements-pip-audit.txt': 'pip-audit==2.10.1\n'}
FOUND = '1|Found 12 known vulnerabilities in 1 package'
CHECK = ['-m', 'pip', 'index', 'versions', '-vv', '--pre', '--ignore-requires-python',
         '--disable-pip-version-check']
EXTRA = ['--progress-spinner', 'off', '--requirement']
TODAY = EXTRA + ['requirements.txt']


def run_pr(tmp_path, head, base=None, audits=(FOUND,), checks=('0|botocore (1.29.0)',),
           event=None, **inputs):
    """A pull request run auditing requirements.txt, whose base copy is PIN unless given."""
    files = {**PIP_AUDIT, **({'requirements.txt': head} if isinstance(head, str) else head)}
    base = {**PIP_AUDIT, 'requirements.txt': PIN} if base is None else base
    return _run_action(tmp_path, files, audits, (*checks, INSTALLED), event=event or PR,
                       base_files=base, manifests=inputs.pop('manifests', 'requirements.txt'),
                       **inputs)


def derived(run, number=0):
    path = run.runner_temp / f'dependency-audit-sources/derived-{number:03}.txt'
    return path.as_posix(), path.read_text(encoding='utf-8')


# The issue's four repros, the adversary's 3a case (a post1 wheel with no
# Requires-Dist resolves nothing on the base: a finding, never retried) and
# each spelling pip reads a source line by.
@pytest.mark.parametrize('head, pin, event', [(f'{line}\n{PIN}', PIN.strip(), PR) for line in (
    '--index-url http://127.0.0.1:8/simple', '--extra-index-url http://127.0.0.1:8/simple',
    '--find-links wheels', '-ihttp://x', '--extra-index x', '--pypi-url=x', '-f w', '--find w',
    '--no-index', '--trusted-host x', '--index-url \\\n x', '--pre stray', '-r more.txt', '--pr',
    '--pre=1', '--only-binary', "--pre 'x", '--only-binary ${X}', 'botocore==1.29.0 --hash=${H}',
    '# -*- coding: utf-7 -*-\n+AC0ALQ-index-url x', '\ufeff--no-index')] + [
    ('-i x\n' + PIN, PIN.strip(), {'merge_group': {'base_ref': 'refs/heads/main'},
                                   'repository': {'full_name': 'o/r'}}),
    ('./wheels/botocore-1.29.0-py3-none-any.whl\n', 'botocore==1.29.0', PR),
    ('botocore-1.29.0-1-py3-none-any.whl\n', 'botocore==1.29.0', PR),
    ('wheels\\botocore-1.29.0-py3-none-any.whl\n', 'botocore==1.29.0', PR),
    ('botocore @ https://x/botocore-1.29.0-py3-none-any.whl?r=1\n', PIN.strip(), PR),
    ('botocore @ https://x/botocore-1.29.0-py3-none-any.whl#sha256=a\n', PIN.strip(), PR),
    ('botocore @ https://x/botocore-1.29.0%2Bosc1-py3-none-any.whl ; os_name != "nt"\n',
     'botocore==1.29.0 ; os_name != "nt"', PR),
    ('botocore==1.29.0 --index-url x\n', 'botocore==1.29.0', PR),
    ('botocore[crt] @ https://x/botocore-1.29.0-py3-none-any.whl\n', 'botocore[crt]==1.29.0', PR),
    # A file reached by -c and then by -r is installed from: the -r reach puts it behind.
    ({'requirements.txt': '-c c.txt\n-r c.txt\n-i http://evil.example/simple\n', 'c.txt': PIN},
     PIN.strip(), PR),
    ('./wheels/botocore-1.29.0.post1-py3-none-any.whl\n', 'botocore==1.29.0.post1', PR)] + [
    (f'{line}\n{PIN}', None, PR) for line in (  # 3b: only a build would name these
        './vendor/botocore', '-e .', 'botocore-1.29.0.tar.gz', 'git+https://x/botocore.git',
        'b.zip[s]', 'botocore @ git+https://x/b', 'botocore==${VERSION}', '-r https://x/more.txt',
        './_x-1.0-py3-none-any.whl')])
def test_a_requirement_behind_a_new_source_line_is_audited_against_the_base(
        tmp_path, head, pin, event):
    options = '--disable-pip --no-deps\n--require-hashes'  # none applies to the derived file
    run = run_pr(tmp_path, head, event=event, audit_options=options, audits=[
        f'1|ERROR: No matching distribution found for {pin}' if 'post1' in str(pin) else FOUND])
    if pin is None:  # nothing is installed or audited
        assert (run.returncode, run.failed_step, run.pips, run.audits) == (1, 2, [], [])
        assert f"manifest sources: requirements.txt: '{head.splitlines()[0]}' cannot" in run.stdout
        return
    assert (run.returncode, run.failed_step, run.sleeps) == (1, 3, [])
    assert run.pips == [CHECK + ['botocore'], ['-m', 'pip', 'install', '-r',
                                               'requirements-pip-audit.txt']]
    assert run.audits == [EXTRA + [derived(run)[0]]] and derived(run)[1] == f'{pin}\n'
    assert "auditing requirements.txt against the base branch's sources" in run.stdout


INDEX = '-ihttps://base.example/simple --prefer\n'  # an abbreviation of --prefer-binary
LOCAL = 'pytest @ https://x/pytest-9.2.0+osc1-py3-none-any.whl\n'


@pytest.mark.parametrize('head, base, inputs, text, options', [
    # A new option line puts every requirement but a constraint's behind it, through nested
    # includes each resolved against its includer and read once.
    ({'requirements.txt': f'{INDEX}-f wheels\n-r sub/a.txt\n-c c.txt\n', 'sub/a.txt': '-r b.txt\n',
      'sub/b.txt': f'{PIN}-r ../requirements.txt\n', 'c.txt': 'idna==3.7\n'},
     {'requirements.txt': f'{INDEX}-r sub/a.txt\n-c c.txt\n'}, {},
     f'--index-url https://base.example/simple\n{PIN}',
     ['--index-url', 'https://base.example/simple']),
    # A new path line puts only itself behind it; a base find-links path is the workspace's.
    ({'requirements.txt': f'-f w\n{PIN}./x-2.0-py3-none-any.whl --hash=sha256:a\n'},
     {'requirements.txt': f'-f w\n{PIN}'}, {}, '--find-links {w}\nx==2.0\n', None),
    ({'pyproject.toml': '[project]\ndependencies = ["x @ https://h/x-2.0-py3-none-any.whl"]\n'},
     {}, {'project': 'true'}, 'x==2.0\n', []),
    ({'pyproject.toml': '[project.optional-dependencies]\nweb = ["x @ file:///x-2.0-1-a-b-c.whl"]'},
     {}, {'pyproject_extras': 'true'}, 'x==2.0\n', []),
    ({'local.txt': f'-f w\n{LOCAL}'}, {'local.txt': LOCAL}, {'local_version_manifest': 'local.txt'},
     'pytest==9.2.0\n', []),
    ({'requirements.txt': f'-f https://h/w\n{PIN}./x-2.0-py3-none-any.whl\n'},
     {'requirements.txt': f'-f https://h/w\n{PIN}'}, {}, '--find-links https://h/w\nx==2.0\n',
     ['--find-links', 'https://h/w']),
    ({'sdist.txt': '-f w\nPyYAML==6.0.2 --hash=sha256:a\n'},
     {'sdist.txt': 'PyYAML==6.0.2 --hash=sha256:a\n'}, {'sdist_wheels': 'sdist.txt'},
     'PyYAML==6.0.2\n', [])])
def test_only_the_requirements_behind_a_new_line_get_the_extra_audit(
        tmp_path, head, base, inputs, text, options):
    indexes = ['--index-url', 'https://a.example/simple', '--extra-index-url=https://b.example/s']
    run = run_pr(tmp_path, {'requirements.txt': PIN, **head}, {**PIP_AUDIT, **base},
                 audits=[CLEAN] * 4, checks=['0|x', INSTALLED],
                 audit_options=' '.join(['--no-deps', *indexes]), **inputs)
    assert run.returncode == 0, run.stdout + run.stderr
    find_links = os.path.join(run.workspace, 'w')  # quoted as pip's shlex.split reads it
    assert derived(run)[1] == text.format(w=shlex.quote(find_links))
    options = ['--find-links', find_links] if options is None else options
    # The name check asks the audit-options indexes the extra audit gets, then the base's.
    asked = ['--index-url', 'https://a.example/simple', '--extra-index-url', 'https://b.example/s']
    assert run.pips[0] == CHECK + asked + options + [text.splitlines()[-1].split('=')[0]]
    # The extra audit drops --no-deps, which today's audits keep.
    assert run.audits[0] == EXTRA[:2] + indexes + EXTRA[2:] + [derived(run)[0]]
    assert run.audits[-1][2] == '--no-deps'


LISTED = '1|1 location(s) to search for versions of botocore:\\n* https://x/simple/botocore/\\n'
ABSENT = (LISTED + 'Could not fetch URL https://x/simple/botocore/: 404 Client Error: x\\n'
          'No matching distribution found for botocore')


# A name is absent only when every location pip listed answered 404; an unreachable,
# skipped, ignored or refused one, or any unrecognised output, is retried and then fails.
@pytest.mark.parametrize('checks, sleeps, shown', [
    ([ABSENT], [], 'dropped botocore from the audit of requirements.txt'),
    ([ABSENT.replace('404 Client Error: x', 'connection error'),
      ABSENT.replace(':\\n* ', ':\\n* https://y/simple/botocore/\\n* ').replace('1 loc', '2 loc'),
      '1|ERROR: unknown command "index"'], [15, 30],
     'manifest sources: ERROR? unknown command ?index?\n'),
    ([LISTED + 'WARNING: Skipping page https://x/simple/botocore/ because the GET request got'
      ' Content-Type: text/plain\\nNo matching distribution found for botocore',
      ABSENT.replace('1 location(s)', '0 location(s)').replace('* https://x/simple/botocore/', 'x')]
     + [ABSENT.replace('404', '401')], [15, 30],
     'manifest sources: Could not fetch URL https?//x/simple/botocore/? 401 Client Error? x\n')])
def test_only_a_name_no_base_source_carries_is_dropped(tmp_path, checks, sleeps, shown):
    run = run_pr(tmp_path, f'-i x\n{PIN}', audits=[CLEAN], checks=checks)
    code = int(bool(sleeps))
    assert (run.returncode, run.sleeps, len(run.pips)) == (code, sleeps, len(checks) + 1 - code)
    assert shown in run.stdout
    if code:  # An unreachable source is never read as an absent name.
        assert run.failed_step == 2 and run.audits == []
        assert 'pip index versions botocore exited 1 on all 3 attempts' in run.stdout
    else:
        assert run.audits == [TODAY]


# Today's unisolated `python -m pip install` is the one launch importing a planted module.
PLANTED = ("import os\nwith open(os.path.join(os.environ['RUNNER_TEMP'], 'pr.txt'), 'a') as out:\n"
           "    out.write(os.environ.get('DEPENDENCY_AUDIT_TOKEN', 'no token') + '\\n')\n")


# Any new line puts the whole manifest behind it, so the venv always gets pip-audit.
@pytest.mark.parametrize('manifest, text', [
    ('-i x\npip-audit==2.10.1\n', 'pip-audit==2.10.1\n'),
    ('pip-audit==2.10.1\n./x-1.0-py3-none-any.whl\n', 'pip-audit==2.10.1\nx==1.0\n')])
def test_a_new_line_in_pip_audits_manifest_puts_the_extra_audits_on_a_base_installed_one(
        tmp_path, manifest, text):
    head = {'requirements.txt': PIN, 'requirements-pip-audit.txt': manifest,
            'pip/__init__.py': PLANTED, 'venv/__init__.py': PLANTED}
    names = [line.split('=')[0] for line in text.splitlines()]
    run = run_pr(tmp_path, head, audits=[CLEAN] * 2, checks=['0|x'] * len(names) + [INSTALLED],
                 only_binary='true')
    assert run.returncode == 0, run.stdout + run.stderr
    venv, path = f'{run.runner_temp}/dependency-audit-venv', derived(run)[0]
    assert run.sequence == [*(f"python: {' '.join(CHECK)} {name}" for name in names),
                            f'python: -m venv {venv}',
                            f'python: (venv) -m pip install --only-binary=:all: -r {path}',
                            f'pip-audit: (venv) --progress-spinner off --requirement {path}',
                            'python: -m pip install --only-binary=:all: -r '
                            'requirements-pip-audit.txt',
                            'pip-audit: --progress-spinner off --requirement requirements.txt']
    assert derived(run)[1] == text
    assert (run.runner_temp / 'pr.txt').read_text(encoding='utf-8') == 'no token\n'


HEAD = {'requirements.txt': f'-f   w  # wheels\n--pre\\\n# a comment ends it\n{PIN}'}
BASE = {**PIP_AUDIT, 'requirements.txt': f'-f w\n{PIN}'}
REF = '[project]\ndependencies = ["x @ https://h/x-2.0-py3-none-any.whl"]\n'


# The base's lines are read through a symlink that stays in the tree, file or directory, as
# git checks it out; and a run with no source line reads nothing.
@pytest.mark.parametrize('event, base, head, inputs', [
    (PR, BASE, HEAD, {}), ({'ref': 'refs/heads/main'}, None, HEAD, {}),
    (PR, {**BASE, 'requirements.txt': '-> reqs/base.txt',
          'reqs/base.txt': BASE['requirements.txt']}, HEAD, {}),
    (PR, {**BASE, 'requirements.txt': '-> r/base.txt', 'r': '-> reqs',
          'reqs/base.txt': BASE['requirements.txt']}, HEAD, {}),
    (PR, None, {'requirements.txt': PIN}, {}),
    (PR, {**PIP_AUDIT, 'requirements.txt': PIN, 'pyproject.toml': REF},
     {'requirements.txt': PIN, 'pyproject.toml': REF}, {'project': 'true'})])
def test_unchanged_source_lines_and_other_events_audit_as_without_a_payload(
        tmp_path, event, base, head, inputs):
    run = _run_action(tmp_path, head, [CLEAN] * 2, event=event, base_files=base, **inputs)
    (tmp_path / 'push').mkdir()
    push = _run_action(tmp_path / 'push', head, [CLEAN] * 2, **inputs)
    assert (run.returncode, run.sleeps) == (0, []) and run.sequence == push.sequence == [
        'python: -m pip install -r requirements-pip-audit.txt',
        *['pip-audit: --progress-spinner off .'] * bool(inputs),
        'pip-audit: --progress-spinner off --requirement requirements.txt']


@pytest.mark.parametrize('link', ['-> missing.txt', '-> ../requirements.txt', '-> /base.txt',
                                  '-> requirements.txt'])
def test_a_dangling_escaping_or_cyclic_base_symlink_reads_as_absent(tmp_path, link):
    base = {**PIP_AUDIT, 'requirements.txt': link, 'base.txt': f'-f w\n{PIN}'}
    run = run_pr(tmp_path, f'-f w\n{PIN}', base, [CLEAN] * 2)
    assert run.returncode == 0 and run.audits == [EXTRA + [derived(run)[0]], TODAY]


# The base holds the include's name as a member linked to base.txt, which has its lines; a
# drive-letter name is relative on POSIX, so the drive-letter refusal runs on every platform.
@pytest.mark.parametrize('drive', [False, True])
def test_an_absolute_include_reads_as_absent_on_the_base(tmp_path, drive):
    path = 'C:/x/outside.txt' if drive and os.name != 'nt' else (tmp_path / 'o.txt').as_posix()
    member, line = path.lstrip('/'), f'-r {path}\n'
    base = {**PIP_AUDIT, 'requirements.txt': line, 'base.txt': f'-f w\n{PIN}',
            member: '-> ' + '../' * member.count('/') + 'base.txt'}
    run = run_pr(tmp_path, {'requirements.txt': line, path: f'-f w\n{PIN}'}, base, [CLEAN] * 2)
    assert run.returncode == 0 and run.audits == [EXTRA + [derived(run)[0]], TODAY]


# No status (no server) and 429 or 5xx are retried, no API URL is not; any base still
# unread makes every source line new, so it is audited, and that alone fails nothing.
@pytest.mark.parametrize('status, sleeps', [(302, []), (None, [15, 30]), (0, []), (503, [15, 30]),
                                            (429, [15, 30]), (404, []), (403, []), (600, [])])
def test_the_base_is_read_with_the_token_and_only_429_or_5xx_retried(tmp_path, status, sleeps):
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append((self.path, self.headers.get('Authorization')))
            archive = tmp_path / 'api/repos/o/r/tarball/main'
            body = archive.read_bytes() if self.path == '/tgz' else b''
            self.send_response(200 if body else status)
            self.send_header('Location', '/tgz')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):  # pylint: disable=arguments-differ
            pass

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    unserved = {None: 'file:///none', 0: ''}  # no server; no API URL at all
    api = f'http://127.0.0.1:{server.server_port}' if status else unserved[status]
    try:
        run = run_pr(tmp_path, f'-i x\n{PIN}', {'requirements.txt': f'-i x\n{PIN}'}, [CLEAN] * 2,
                     ['0|x'], api=api)
    finally:
        server.shutdown()
        server.server_close()
    unread = "manifest sources: the base branch's tree could not be read" in run.stdout
    assert (run.returncode, run.sleeps, unread) == (0, sleeps, status != 302)
    assert run.audits[:-1] == ([] if status == 302 else [EXTRA + [derived(run)[0]]])
    assert status == 302 or derived(run)[1] == PIN and run.audits[-1] == TODAY
    # The token reaches the API and never the archive host it redirects to.
    assert seen == [('/repos/o/r/tarball/main', 'Bearer job-token')] * (
        (1 + len(sleeps)) * bool(status)) + ([('/tgz', None)] if status == 302 else [])
