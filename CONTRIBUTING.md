# Contributing

Patches welcome. This is a small project maintained by one person, so a short issue before a
large change saves us both time.

## Getting set up

```sh
git clone https://github.com/vikozs/linux-motd.git
cd linux-motd
python3 -m venv .venv && . .venv/bin/activate
pip install https://github.com/vikozs/linux-fleet-common/archive/refs/heads/main.tar.gz -e ".[dev]"
pytest
ruff check .
```

## House rules

**Generated shell is tested by running it.** The suite compiles templates and executes the
result under a real `sh`. A test that asserts on the compiled string is checking the compiler,
not the behaviour. Both are welcome, but the second one is the one that catches bugs.

**Target-side code is POSIX shell with no dependencies.** The renderer runs at login on hosts
that may have no Python and an old `bash`. Test under `dash`, not just `bash`. CI does this
for you, but finding out locally is faster.

**Parse `/proc`, not command output.** `uptime`, `free`, `df` and `hostname -I` vary by
version, locale and column padding. `/proc/uptime`, `/proc/loadavg`, `/proc/meminfo` and
`df -P` do not. Where a command is unavoidable, force `LC_ALL=C` and POSIX output mode.

**Anchor every match.** `grep -x`, exact `case` patterns, or exit codes. Substring matching
is how `"active"` once matched `"inactive"` in linux-audit and produced a page of false
passes. `dnf check-update` and `needs-restarting -r` both signal by exit code; grepping their
output is fragile across versions.

**Latency is correctness.** Anything invoking a package manager, the network, `find` or `du`
belongs on the slow path. A renderer that adds two seconds to every login, multiplied by a
monitoring check that SSHes into 200 hosts every minute, is a self-inflicted outage.

**A write is not done until it has been read back.** If you add a write path, hash the result
and compare. On SELinux hosts, check the context too: a file can land with the right bytes and
the wrong label, and pam will ignore it while the tool reports success.

**Rollback deletes.** If your change creates a new file on a target, make sure it is recorded
in the manifest with `existed: false`, and add a test that install-then-rollback leaves the
host byte-identical.

## The profile.d guards

If your change touches `assets/profile_hook.sh` or the guards at the top of
`assets/render_prelude.sh`, test it with a real `scp`, `sftp get` and `rsync` against an
installed host. A `profile.d` script that writes to stdout unconditionally corrupts all three
across the whole fleet, and the symptom does not obviously point at a login banner.

Reading the code is not sufficient. This is the highest blast radius in the project.

## Adding a banner field

1. Declare it in `fields.py` with the correct cost class (`FAST`, `SLOW`, `META`).
2. Fast fields are collected in `assets/render_prelude.sh`. Slow fields go in
   `assets/refresh.sh` and are read from the cache.
3. Set `issue_ok` deliberately. It defaults to false, and it should stay false for anything
   that identifies the host, its software, or its posture.
4. Add a test that renders it under `sh`.

## Commits and PRs

Small, focused commits with a plain description of what changed and why. The PR template has
a checklist; it is short and each item exists because something once went wrong.

## Licence

Contributions are accepted under the MIT licence, same as the project.
