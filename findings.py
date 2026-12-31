"""Report the vulnerabilities the audits recorded, and file an issue for each.

`pip JSON SOURCE` prints and records what one pip-audit call wrote to JSON; `report` names each
vulnerability of the run once, with its CVE; `file` files the issues that are missing. A record
is a JSON line of $RUNNER_TEMP/dependency-audit-findings; its `fixed` lists the versions or
requirements that fix the vulnerability, or is null where the audit does not say.
"""
import html
import http.client
import io
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

KINDS = ('CVE', 'GHSA', 'PYSEC', 'RUSTSEC')


def safe(text):
    """Text that can neither start a workflow command nor end a line."""
    return re.sub(r'[^A-Za-z0-9@/._~+\- ]', '?', str(text))


def requirement(text):
    return text if re.fullmatch(r'[0-9A-Za-z.*<>=|, ~^+-]+', text) else safe(text)


def temporary(name):
    return os.path.join(os.environ['RUNNER_TEMP'], f'dependency-audit-{name}')


def record(entries):
    with open(temporary('findings'), 'a', encoding='utf-8') as handle:
        handle.writelines(f'{json.dumps(entry)}\n' for entry in entries)


def pip(path, source):
    """The table pip-audit would print; any other format audit-options asks for prints as it is."""
    try:
        with open(path, encoding='utf-8') as handle:
            text = handle.read()
    except OSError:
        return  # the call failed before its report
    try:
        packages = json.loads(text)['dependencies']
        found = [(package, entry) for package in packages for entry in package.get('vulns', [])]
        record({'ids': [entry['id'], *entry['aliases']], 'title': entry.get('description', ''),
                'package': package['name'], 'version': package['version'], 'source': source,
                'fixed': entry['fix_versions']} for package, entry in found)
    except (ValueError, KeyError, TypeError):
        print(text, end='')
        return
    rows = [(package['name'], package['version'], entry['id'], ','.join(entry['fix_versions']))
            for package, entry in found]
    skipped = [(package['name'], package['skip_reason']) for package in packages
               if 'skip_reason' in package]
    for header, table in ((('Name', 'Version', 'ID', 'Fix Versions'), rows),
                          (('Name', 'Skip Reason'), skipped)):
        if table:
            widths = [max(map(len, column)) for column in zip(header, *table)]
            for row in (header, ['-' * width for width in widths], *table):
                print(' '.join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip())


def request(url, token=None, method='GET', data=None):
    """(JSON answer, Link header); raises OSError once the retries are spent.

    A write is repeated only on a rate limit: one that went unanswered may have been done.
    """
    asked = urllib.request.Request(url, None if data is None else json.dumps(data).encode(),
                                   method=method)
    asked.add_header('User-Agent', 'dependency-audit')
    if token:
        asked.add_unredirected_header('Authorization', f'Bearer {token}')
    for attempt in (1, 2, 3):
        wait = 5 * attempt
        try:
            with urllib.request.urlopen(asked, timeout=20) as response:
                return json.load(response), response.headers.get('Link', '')
        except urllib.error.HTTPError as error:
            limited = error.code == 429 or error.code == 403 and (
                'Retry-After' in error.headers or error.headers.get('X-RateLimit-Remaining') == '0')
            if limited and attempt == 3:
                raise OSError('rate limit') from error
            if attempt == 3 or not (limited or method == 'GET' and error.code >= 500):
                raise
            after = error.headers.get('Retry-After', '')
            wait = min(int(after), 60) if after.isdigit() else wait
        except (OSError, ValueError, http.client.HTTPException) as error:  # no whole answer
            if attempt == 3 or method != 'GET':
                raise OSError(type(error).__name__) from error
        time.sleep(wait)
    raise AssertionError('unreachable')


def merged(groups):
    """Records and groups that share an identifier become one group: {'ids', 'entries', ...}."""
    result = []
    for group in groups:
        same = [other for other in result if other['ids'] & group['ids']]
        result = [other for other in result if other not in same]
        result.append({'ids': group['ids'].union(*(other['ids'] for other in same)),
                       'entries': sum((other['entries'] for other in same), []) + group['entries'],
                       'known': group['known'] and all(other['known'] for other in same)})
    return result


def named(ids):
    """The identifiers, the main one first."""
    return sorted(ids, key=lambda name: next(
        ((index, name) for index, kind in enumerate(KINDS) if name.startswith(f'{kind}-')),
        (len(KINDS), name)))


def cve(group):
    return next((name for name in named(group['ids']) if name.startswith('CVE-')), None)


def look_up(groups):
    """Add what osv.dev knows of each group with no CVE, or with no word on its fix."""
    down = []

    def ask(name):
        if not down:
            try:
                return request(os.environ['DEPENDENCY_AUDIT_OSV_URL']
                               + urllib.parse.quote(name, safe=''))[0]
            except urllib.error.HTTPError as error:
                if error.code in (400, 404):  # not an identifier osv.dev has
                    return {}
                down.append(name)
            except OSError:
                down.append(name)
        return None

    for group in groups:
        group['asked'] = [] if cve(group) and all(
            entry['fixed'] is not None for entry in group['entries']) else named(group['ids'])
    names = sorted({name for group in groups for name in group['asked']})
    with ThreadPoolExecutor(8) as pool:
        answers = dict(zip(names, pool.map(ask, names)))
    for group in groups:
        found = [answers[name] for name in group['asked']]
        group['known'] = None not in found
        found = list(filter(None, found))
        group['ids'] = group['ids'].union(*(answer.get('aliases', []) for answer in found))
        for entry in group['entries']:
            if entry['fixed'] is None and group['known']:
                entry['fixed'] = [
                    event['fixed'] for answer in found for affected in answer.get('affected', [])
                    if affected.get('package', {}).get('name') == entry['package']
                    for span in affected.get('ranges', []) if span['type'] != 'GIT'
                    for event in span['events'] if 'fixed' in event]
    return merged(groups)


def release(version):
    """A version's release numbers, comparable: no trailing zeros, no pre-release part."""
    numbers = re.match(r'v?(\d+(?:\.\d+)*)', version)
    return tuple(map(int, re.sub(r'(\.0+)+$', '', numbers.group(1)).split('.'))) if numbers else ()


def first_fix(entry):
    """The first version above the installed one that fixes it, '' for none, None if unknown."""
    if entry['fixed'] is None:
        return None
    # A requirement (cargo-audit's, pnpm's) fixes from its lower bound on.
    bounds = [bound for text in entry['fixed']
              for bound in re.findall(r'(?:^|[\s,|=^~])(\d[0-9A-Za-z.+-]*)', re.sub(
                  r'<=?\s*[^\s,|]+', '', text))]
    above = [bound for bound in bounds if release(bound) > release(entry['version'])]
    return min(above, key=release) if above else ' or '.join(
        text for text in entry['fixed'] if text != '<0.0.0')


def title(group):
    """The shortest description the audits gave, on one line."""
    texts = [' '.join(entry['title'].split()) for entry in group['entries']
             if entry['title'] != 'N/A']  # pip-audit's word for none
    text = min(filter(None, texts), key=len, default='no description')
    return text if len(text) <= 200 else f'{text[:200].rsplit(" ", 1)[0]} ...'


def affected(group):
    """[(package, version, sources, first fix)], each package version once."""
    found = {}
    for entry in group['entries']:
        sources, fixes = found.setdefault((entry['package'], entry['version']), ({}, set()))
        sources[entry['source']] = None
        fixes.add(first_fix(entry))
    return [(*key, list(sources), min(filter(None, fixes), key=release,
                                      default='' if '' in fixes else None))
            for key, (sources, fixes) in sorted(found.items())]


def fix(version):
    return ('the version that fixes it is unknown' if version is None else
            f'first fixed in {requirement(version)}' if version else 'no release fixes it')


def lines(group):
    others = ', '.join(safe(name) for name in named(group['ids']) if name != cve(group))
    main = cve(group) or ('no CVE assigned' if group['known'] else
                          'CVE unknown, as api.osv.dev did not answer')
    yield f"{safe(main)}{f' ({others})' if others else ''}: {safe(title(group))}"
    for package, version, sources, fixed in affected(group):
        yield (f"  {safe(package)} {safe(version)} in {', '.join(map(safe, sources))}:"
               f' {fix(fixed)}')


def issue(group):
    environ = os.environ
    packages = sorted({entry['package'] for entry in group['entries']})
    shown = ', '.join(map(safe, packages[:5]))
    if len(packages) > 5:
        shown += f' and {len(packages) - 5} more'
    text = html.escape(title(group), quote=False).replace('@', '&#64;')
    brought = '\n'.join(
        f"- `{safe(package)}` {safe(version)}, brought in by "
        f"{', '.join(f'`{safe(source)}`' for source in sources)}: {fix(fixed)}"
        for package, version, sources, fixed in affected(group))
    run = (f"{environ['GITHUB_SERVER_URL']}/{environ['GITHUB_REPOSITORY']}/actions/runs/"
           f"{environ['GITHUB_RUN_ID']}")
    return {
        'ids': named(group['ids']),
        'title': f"{shown} {'are' if len(packages) > 1 else 'is'} affected by"
                 f" {safe(named(group['ids'])[0])}",
        'body': f"""## Description

{text}

{brought}

Identifiers: {', '.join(map(safe, named(group['ids'])))}

## Expected Behavior

The files above bring in no affected version, or the audit excepts the advisory with the reason.

## Discovered During

The dependency audit of {run}
"""}


def covers(filed, ids):
    """Whether an issue is about one of the ids: its title or its Identifiers line has it."""
    text = '\n'.join([filed['title'], *re.findall(r'^Identifiers:.*', filed['body'] or '', re.M)])
    return any(re.search(rf'(?<![\w-]){re.escape(name)}(?![\w-])', text, re.I) for name in ids)


def file_issues(wanted):
    token = os.environ['DEPENDENCY_AUDIT_TOKEN']
    url = f"{os.environ['GITHUB_API_URL']}/repos/{os.environ['GITHUB_REPOSITORY']}/issues"

    def open_issues():
        page, found = f'{url}?state=open&per_page=100', []
        while page:
            answer, link = request(page, token)
            found += [entry for entry in answer if 'pull_request' not in entry]
            following = re.search(r'<([^>]+)>; rel="next"', link)
            page = following and following.group(1)
        return found

    filed, created = open_issues(), []
    for new in wanted:
        ids = new.pop('ids')
        have = next((entry for entry in filed if covers(entry, ids)), None)
        if have:
            print(f"{safe(ids[0])} has issue {safe(have['number'])}")
            continue
        if created:
            time.sleep(1)  # GitHub's advice for a series of writes
        number = request(url, token, 'POST', new)[0]['number']
        created.append((ids, number))
        print(f'filed issue {safe(number)} for {safe(ids[0])}')
    # A run beside this one may have filed the same between the list and the write.
    filed = open_issues() if created else []
    for ids, number in created:
        first = min((entry['number'] for entry in filed if covers(entry, ids)), default=number)
        if first < number:
            request(f'{url}/{number}/comments', token, 'POST', {'body': f'Duplicate of #{first}'})
            request(f'{url}/{number}', token, 'PATCH',
                    {'state': 'closed', 'state_reason': 'not_planned'})
            print(f'closed issue {number}: another run filed issue {first}')


def report():
    """Print every vulnerability with its CVE, and leave the issues for the step that files."""
    with open(temporary('findings'), encoding='utf-8') as handle:
        entries = [json.loads(line) for line in handle]
    groups = look_up(merged({'ids': set(entry['ids']), 'entries': [entry], 'known': True}
                            for entry in entries))
    groups.sort(key=lambda group: named(group['ids']))
    with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as handle:
        handle.write('found=true\n')
    print(f"{len(groups)} known vulnerabilit{'y' if len(groups) == 1 else 'ies'}:")
    for group in groups:
        print('\n'.join(lines(group)))
    with open(temporary('issues'), 'w', encoding='utf-8') as handle:
        json.dump([issue(group) if group['known'] else None for group in groups], handle)


def file():
    with open(temporary('issues'), encoding='utf-8') as handle:
        wanted = json.load(handle)
    if None in wanted:
        print(f'::warning::No issue was filed for {wanted.count(None)} of the {len(wanted)}'
              ' vulnerabilities, because api.osv.dev did not say whether they have a CVE; the'
              ' next run on the default branch files them.')
    try:
        file_issues([entry for entry in wanted if entry])
    except urllib.error.HTTPError as error:
        if error.code in (403, 404):
            print('::warning::The job token lacks the permission issues: write, so not every'
                  ' vulnerability has its issue. Grant it under permissions: of the audit job.')
        else:
            print(f'::warning::GitHub answered {error.code} to the filing of issues, so not every'
                  ' vulnerability has its issue; the next run on the default branch tries again.')
    except OSError as error:
        print(f'::warning::GitHub did not answer the filing of issues ({safe(error)}), so not'
              ' every vulnerability has its issue; the next run on the default branch tries again.')


def print_utf8():
    """Windows' default cannot print every character."""
    assert isinstance(sys.stdout, io.TextIOWrapper)
    sys.stdout.reconfigure(encoding='utf-8')


if __name__ == '__main__':
    print_utf8()
    MODES = {'pip': pip, 'report': report, 'file': file}
    MODES[sys.argv[1]](*sys.argv[2:])
