# Security Policy

## Supported Versions

| Version | Supported          |
|---------|--------------------|
| latest  | :white_check_mark: |

## Reporting a Vulnerability

If you discover a security vulnerability in sbomify-action, please report it responsibly.

**Do NOT open a public GitHub issue for security vulnerabilities.**

Instead, please send an email to **security@sbomify.com** with:

- A description of the vulnerability
- Steps to reproduce the issue
- Any potential impact assessment
- Suggested fix (if you have one)

We will acknowledge receipt within 48 hours and aim to provide a fix or mitigation within 7 days for critical issues.

## Scope

This security policy covers:

- The sbomify-action GitHub Action
- The sbomify-action CLI tool (published to PyPI)
- The sbomify-action Docker image
- CI/CD workflow configurations in this repository

## Security Best Practices for Users

When using sbomify-action in your workflows:

1. **Pin the action to a specific commit SHA** (e.g., `sbomify/sbomify-action@<full-commit-sha>`, using the full 40-character commit SHA) rather than `@master`
2. **Use minimum required permissions** in your workflow `permissions:` block
3. **Store API tokens as GitHub secrets** — never hardcode them in workflow files
4. **Review SBOM outputs** before uploading to ensure no sensitive information is included

## Error Reports

The action reports its own failures to a Sentry server run by sbomify (`sentry.vikpire.com`). This is on by default.
Turn it off with the environment variable `TELEMETRY=false` or the flag `--no-telemetry`. `SENTRY_DSN` sends the
reports to a Sentry project of your own instead.

A report is sent only for a failure that looks like a defect. Mistakes in the configuration, a missing input file,
rejected credentials and a project that its package manager cannot resolve are not reported. A report contains:

- the version of the action and of Python, the time, and random event ids
- the type of the exception and its call stack: module, function and line number, without variables or source lines
- for a failed tool, its name and a hash of the first line of its error output, which groups equal failures
- for an error that was only logged, the function and line that logged it
- the name of the CI platform, and whether the repository is known to be public
- for a repository that the CI platform reports as public: its name, the workflow or job, the branch or tag, the commit
  and the run id

It does not contain the command line, environment variables, the text of errors and log messages, tool output, package
names, file content or file names from your project, or the name of the machine. As with any request, the server sees the
IP address that it comes from.
