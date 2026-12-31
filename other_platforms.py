"""Write the pins of FILE that pip-audit leaves out, their marker being false on this runner.

A further version of a name takes a further file, as pip-audit refuses both in one.
"""
import os
import re
import sys
from itertools import zip_longest

from pip._vendor.packaging.markers import Marker
from pip._vendor.packaging.requirements import Requirement
from pip._vendor.packaging.utils import canonicalize_name

sys.path.append(os.path.dirname(os.path.abspath(__file__)))  # which -I leaves out
from manifest_sources import (  # pylint: disable=wrong-import-position
    convert, pyproject_requirements, read_workspace, walk)


def requirements(file):
    if file == 'pyproject.toml':
        return pyproject_requirements(read_workspace(file), True, False)
    return [entry.requirement for entry in walk(read_workspace, file)
            if entry.requirement is not None and not entry.constraint]


def left_out(text):
    marker = re.split(r'\s*;\s*', text, maxsplit=1)[1:]
    try:
        return bool(marker) and not Marker(marker[0]).evaluate({'extra': ''})
    except ValueError:  # pip-audit refuses it too
        return False


def pin(text):
    """(name, version), or None without an == pin."""
    try:
        requirement = Requirement((convert(text) or '').split(';')[0])
        (specifier,) = requirement.specifier
    except ValueError:
        return None
    if specifier.operator != '==' or specifier.version.endswith('.*'):
        return None
    return canonicalize_name(requirement.name), specifier.version


def main(file):
    versions = {}
    for text in filter(left_out, dict.fromkeys(requirements(file))):
        pinned = pin(text)
        if pinned is None:
            print(f"NOT audited: {file}: '{text}': its marker is false on this runner, and it has"
                  ' no == pin to look up')
        else:
            versions.setdefault(pinned[0], {})['=='.join(pinned) + '\n'] = None
    for number, lines in enumerate(zip_longest(*versions.values(), fillvalue='')):
        path = os.path.join(os.environ['RUNNER_TEMP'], f'dependency-audit-others-{number:03}.txt')
        with open(path, 'w', encoding='utf-8', newline='\n') as handle:
            handle.writelines(lines)


if __name__ == '__main__':
    main(sys.argv[1])
