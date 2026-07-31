# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-07-30

First release.

### Added

- `preview`, `plan`, `push`, `status`, `verify`, `rollback`, `remove` and `fields` commands.
- Distro detection across RHEL/CentOS/Rocky/Alma 7, 8 and 9, Debian 10-12 and
  Ubuntu 20.04-24.04, with three hook modes (`pam`, `profile`, `both`) chosen automatically
  and overridable per group.
- Template language with `{{ field }}`, conditionals, loops, and the `default`, `pad`,
  `warn`, `upper` and `lower` filters. Compiled to POSIX shell on the control node so the
  target needs no Python.
- Fast path / slow path split: the login-time renderer reads `/proc` and a cache file only;
  package manager and systemd queries run on a systemd timer (or cron) with a randomised
  delay.
- Backups with a manifest recording content hash, mode, owner and SELinux context, plus
  `existed: false` for paths that were absent.
- Approval gate with `y / n / a / q / d`, `--dry-run` and `--yes`.
- Read-back verification of every write, including SELinux context, with per-host rollback
  on any failure.
- Foreign management detection for cloud-init, Puppet, Ansible, Chef and Salt.
- Optional pre-auth banner for `/etc/issue` and `/etc/issue.net`, off by default behind
  `--enable-issue`, using a separate template whose loader rejects every non-`meta.*` field.
- JSON and xlsx run reports, with spreadsheet formula prefixes neutralised.
- Shared inventory via `linux-fleet-common`.

### Security

- Passwords travel via stdin or environment, never argv.
- Scripts are staged over SFTP to a mode-0600 file and executed by path, so `sudo -S` and the
  script body do not contend for stdin. Staged files are removed in a `finally` block.
- The on-target cache is parsed with a key whitelist rather than sourced, so a tampered
  `facts.env` cannot execute anything.
- Host-supplied values are rendered through `printf '%s'` and never used as a format string.
- The generated `profile.d` hook guards on interactivity, tty and an opt-out variable, so it
  cannot corrupt `scp`, `sftp` or `rsync`. CI asserts this on every supported image.

### Known limitations

- The pre-auth banner stays off by default until linux-harden v1.2 stops writing `/etc/issue`
  content. Enabling it before then means two tools write one file.
- `required_phrases` for the pre-auth banner is available but empty by default; no consumer
  of `/etc/issue.net` in the reference fleet has been identified yet.
- RHEL 7 hosts get the `profile.d` hook only, so the banner is not shown to non-bash login
  shells there. That is a limitation of the pam version, not of this tool.
