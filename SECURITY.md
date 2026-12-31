# Security

Report vulnerabilities privately through a
[security advisory on this repository](https://github.com/Nitjsefnie-Actions/dependency-audit/security/advisories/new),
not the public issue tracker. Include the action commit SHA, the calling
workflow with its inputs, and the manifest or lockfile and the observed
behavior needed to reproduce the problem. Reproduce only in a repository you
control.

The action and this repository's workflows are in scope, especially a way for a
pull request to:

- reach the job token, which only the comparison with the base branch and the
  filing of issues hold;
- make the audit pass without auditing what it says it audited;
- start a workflow command or change an issue's text through a package name, an
  advisory or a tool's output.

Resolving a package can run its build code, and the job then holds what that
code left behind. This is how pip works and is no vulnerability by itself; the
README's [Package sources a pull request adds](README.md#package-sources-a-pull-request-adds)
says what the action trusts. A vulnerability in a package the audit reports
belongs to that package.

## What happens after you report

A person acknowledges a report within three working days and gives an
assessment within ten: whether it reproduces, what it affects and, if it is
accepted, roughly when a fix will land. If it takes longer, or the report is
declined, you are told why. One person maintains this project, so these times
depend on that person being available.

Disclosure is coordinated with you. A fix is released before any public
description, and the advisory credits you unless you ask otherwise. No report is
asked to be held for more than ninety days.
