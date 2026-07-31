## What this changes

<!-- One or two sentences. -->

## Why

<!-- The problem, not the diff. -->

---

## Checklist

- [ ] `pytest` passes
- [ ] `ruff check .` passes

If this touches anything that runs on a target host:

- [ ] `shellcheck` passes on the modified asset
- [ ] Tested under `dash`, not only `bash`
- [ ] The renderer still exits silently with no tty

If this touches the profile.d hook or the renderer's guards:

- [ ] Tested with a real `scp`, `sftp get` and `rsync` against an installed host

  > A profile.d script that writes to stdout unconditionally corrupts all three,
  > fleet-wide, and the symptom does not point back at a login banner. Reading
  > the code is not sufficient here.

If this adds or changes a banner field:

- [ ] Declared in `fields.py` with the right cost class
- [ ] Anything invoking a package manager or the network is on the slow path
- [ ] `issue_ok` is set deliberately, defaulting to false

If this touches writes, backups or rollback:

- [ ] New paths are recorded in the manifest with `existed: false`
- [ ] Install-then-rollback leaves the host byte-identical to its prior state
- [ ] Read-back verification still runs and still fails the host on mismatch
