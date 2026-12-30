# Changelog

All notable changes to this project are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
This project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.2.0] - 2026-12-30

### Changed

- `verify` exits with `1` when it finds a difference and says which one. A wrong file mode or
  owner is a difference too, and a push repairs it and starts a stopped timer.
- Inventory, configuration and templates are checked for every selected host before the first
  connection. Unknown keys and wrong types in the `motd` block are errors. Paths, mount points,
  thresholds and names must be plain, because they end up in scripts that root runs.
- `install.cache_dir`, `conf_dir`, the script paths and `safety.backup_dir` may not be shared
  system directories or lie in a temporary place.
- Settings that never had an effect are refused when they ask for something:
  `sudo.prompt_pattern`, `issue.manage_sshd_banner`, `render.width`, `render.utf8`,
  `thresholds.cache_stale_hours` and the `report` section. Values from the old example file are
  still accepted. `sudo.method`, `ssh.timeout`, `ssh.connect_retries`, `issue.manage_mode` and
  `safety.restore_distro_modes_on_remove` now work.
- The markers in `/etc/issue` no longer name the tool, because they are visible before login.
  Blocks of earlier versions are recognised and replaced.
- `remove` sets its backups aside as `removed-...`, so a later installation starts with its own
  baseline.
- `plan` prints the diffs of existing files. With `-v` it prints new files as well.
- The templates moved into the package (`linux_motd/assets/`) and are used when the current
  directory has none.
- Cron runs at even intervals only. Others, such as 45 minutes, are refused.

### Fixed

- Only the inventory `vars` that the template uses are written to the host.
- `accept-new` remembers the key, so a changed one is refused. Entries and comments in
  `known_hosts` are kept.
- Staged scripts live in a directory that is private from the moment it exists.
- Control characters from a host are shown as text in the terminal, and no longer stop the xlsx
  report. Reports are private before the first byte is written.
- `remove` deletes only its own files from the cache directory, covers files that only a later push
  touched, and keeps package updates of the distro scripts it had disabled.
- `rollback` and `remove` work with a broken or missing template, and `rollback` leaves no cache
  behind.
- Ctrl-C during a push restores the host.
- A failing refresh or renderer fails the push. It used to be reported as success with an empty
  banner.
- `--adopt` asks for every file on every host, as documented.
- `--ask-ssh-pass` applies to all selected hosts, `--timeout` to the connection, and
  `render.color` is no longer overridden by the default of `--color`.
- Text outside the markers in `/etc/issue` keeps its bytes in any encoding. Mode and owner stay as
  they are.
- `/etc/issue.net` no longer shows doubled backslashes, and its distro default is recognised.
- A failed package query is no longer shown as zero updates. Obsoleted packages are not counted.
- Network mounts are not touched at login.
- `/home` in `extra_mounts` shows its real numbers in the static banner.
- Changing the scheduler removes the files of the other one. Leaving the `/etc/motd` mode gives
  that file its earlier content back.
- The delay in the cron file works in every shell and is different per host.
- Update scripts that only their owner may execute are disabled as well, and keep their other mode
  bits.
- Half-written banners are never visible in `/etc/motd.d`.
- Templates: a line of dashes, an empty `if` branch, a directive after an expression and `warn` on
  an ordinary field inside a loop.
- `linux-audit` results are read from JSON in any layout.
- Distributions are recognised by whole names, and cloud-init and Salt are reported.

### Added

- `examples/inventory.example.yaml`.
- Tests with a real `scp`, `sftp` and `rsync`, with an SSH server, and of the refresh script.

## [1.1.0] - 2026-12-30

### Changed

- RHEL, Rocky and Alma 8/9 now default to the `pam` hook instead of `both`, which printed the
  whole banner twice at an interactive login. Values there are as fresh as the refresh timer;
  set `hook: profile` for live ones.
- A push removes the banner file of a previously used hook mode.
- `rollback` asks for approval like `push` and `remove`. Unattended runs need `--yes`.
- Exit codes match the documentation: `4` when the operator quits or an approval is needed
  without a terminal, `1` for a blocked host and for a rollback without backups. Both used to
  return `0`.
- The `fields` toggles now work: a disabled field renders as blank. `all_ips` and `arch`
  default to true, because the template already decides what is shown. If your config file sets
  them to false and your template uses them, they are now blank.

### Fixed

- File modes are read through symlinks. For a symlinked `update-motd.d` script the recorded
  mode was that of the link, and rollback applied it to the script. Modes written by 1.0.0 are
  recognised and not applied.
- `rollback --dry-run` and `remove --dry-run` no longer change the host. They list what would
  be restored or removed.
- `remove` works after any number of pushes. Pruning used to delete the backup it needs, which
  left an earlier version of the banner installed. Hosts already in that state are cleaned too.
- Rolling back to an earlier installation keeps the refresh timer enabled.
- `preview` shows the banner. It was always empty.
- The login path no longer calls `hostname -f`, which could wait for DNS at every login.
- A second `push` with the same template makes no changes on RHEL 8/9, and `verify` no longer
  reports the generated file as drift.
- A dropped connection or an unexpected error on one host no longer ends the whole run.
- A failed `stat` or read on the target is an error instead of "the file does not exist", so
  rollback cannot delete a file that was there.
- `!requiretty` in sudoers is no longer mistaken for `requiretty`.

### Added

- End-to-end tests that run the generated commands against a fake host directory.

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
