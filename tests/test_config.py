"""Configuration loading and validation."""

import pytest

from linux_motd.config import _from_mapping
from linux_motd.errors import ConfigError


def cfg(**kwargs):
    base = {"version": 1}
    base.update(kwargs)
    return _from_mapping(base, origin="test.yaml")


def test_defaults_load():
    c = cfg()
    assert c.ssh.concurrency == 10
    assert c.install.hook == "auto"
    assert c.issue.enabled is False


def test_issue_is_off_by_default():
    # Stays off until linux-harden v1.2 stops writing issue content.
    assert cfg().issue.enabled is False


def test_unknown_top_level_key_rejected():
    with pytest.raises(ConfigError, match="unknown top-level key"):
        cfg(safetey={})


def test_unknown_section_key_rejected():
    # A misspelled safety setting that silently does nothing is worse than a crash.
    with pytest.raises(ConfigError, match="unknown key"):
        cfg(safety={"keep_backup": 3})


def test_unknown_field_toggle_rejected():
    with pytest.raises(ConfigError, match="unknown field toggle"):
        cfg(fields={"uptimes": True})


def test_unknown_threshold_rejected():
    with pytest.raises(ConfigError, match="unknown threshold"):
        cfg(thresholds={"disc_pct": 90})


def test_duration_parsing():
    c = cfg(install={"refresh_interval": "45m", "stale_after": "3h", "refresh_splay": "90s"})
    assert c.install.refresh_interval == 2700
    assert c.install.stale_after == 10800
    assert c.install.refresh_splay == 90


def test_bare_integer_duration_is_seconds():
    assert cfg(install={"refresh_interval": 600}).install.refresh_interval == 600


def test_bad_duration_rejected():
    with pytest.raises(ConfigError, match="expected a duration"):
        cfg(install={"refresh_interval": "half an hour"})


def test_enum_validated():
    with pytest.raises(ConfigError, match="must be one of"):
        cfg(install={"hook": "magic"})


def test_keep_backups_below_one_rejected():
    # Pruning must never remove the only backup.
    with pytest.raises(ConfigError, match="at least 1"):
        cfg(safety={"keep_backups": 0})


def test_splay_must_be_shorter_than_interval():
    with pytest.raises(ConfigError, match="shorter than refresh_interval"):
        cfg(install={"refresh_interval": "5m", "refresh_splay": "10m"})


def test_stale_after_must_exceed_interval():
    # Otherwise the cache is reported stale between every scheduled run.
    with pytest.raises(ConfigError, match="must exceed refresh_interval"):
        cfg(install={"refresh_interval": "30m", "stale_after": "10m"})


def test_relative_install_path_rejected():
    with pytest.raises(ConfigError, match="absolute path"):
        cfg(install={"conf_dir": "etc/linux-motd"})


def test_relative_issue_path_rejected():
    with pytest.raises(ConfigError, match="must be absolute"):
        cfg(issue={"paths": ["etc/issue"]})


def test_identical_sentinels_rejected():
    with pytest.raises(ConfigError, match="sentinels must differ"):
        cfg(issue={"sentinel_begin": "X", "sentinel_end": "X"})


def test_threshold_must_be_numeric():
    with pytest.raises(ConfigError, match="must be a number"):
        cfg(thresholds={"disk_pct": "high"})


def test_narrow_width_rejected():
    with pytest.raises(ConfigError, match="not usable"):
        cfg(render={"width": 20})


def test_colour_default_is_auto():
    assert cfg().render.color == "auto"


def test_markers_default_on():
    # Breaches must survive colour suppression in the pam hook.
    assert cfg().render.markers is True
