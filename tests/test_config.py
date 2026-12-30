"""Configuration loading and validation."""

import pytest

from linux_motd.config import _from_mapping, cron_schedule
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


@pytest.mark.parametrize("section, key, old, other", [
    ("render", "width", 80, 100), ("render", "utf8", "auto", "never"),
    ("issue", "manage_sshd_banner", False, True), ("thresholds", "cache_stale_hours", 2, 5),
])
def test_settings_that_never_worked_are_refused(section, key, old, other):
    cfg(**{section: {key: old}})  # what the old example file contains
    with pytest.raises(ConfigError, match="has no effect"):
        cfg(**{section: {key: other}})


@pytest.mark.parametrize("path", [
    "/etc", "/var/cache", "/opt", "/usr/local/sbin", "/tmp/motd", "/var/tmp/motd", "/home/a/b",
    "/var/cache/a b", "/var/cache/a'b", "/var/cache/x/../..", "/var/cache/x/",
])
def test_dangerous_install_paths_rejected(path):
    for key in ("cache_dir", "conf_dir"):
        with pytest.raises(ConfigError, match=key):
            cfg(install={key: path})
    with pytest.raises(ConfigError, match="backup_dir"):
        cfg(safety={"backup_dir": path})


@pytest.mark.parametrize("block", [
    {"ssh": {"concurrency": "10"}}, {"ssh": {"concurrency": True}}, {"ssh": {"timeout": 0}},
    {"safety": {"verify_after_write": "yes"}}, {"issue": {"paths": "/etc/issue"}},
    {"install": {"profile_name": "../x.sh"}}, {"install": {"profile_name": "motd"}},
    {"install": {"update_motd_name": "99.motd"}}, {"install": {"refresh_interval": 10}},
    {"thresholds": [1]}, {"thresholds": {"disk_pct": float("inf")}}, {"fields": ["kernel"]},
    {"fields": {"extra_mounts": ["/srv'; id; '"]}}, {"fields": {"extra_mounts": ["/a b"]}},
    {"fields": {"extra_mounts": "/srv"}}, {"issue": {"sentinel_begin": ""}},
])
def test_wrong_types_and_values_are_config_errors(block):
    with pytest.raises(ConfigError):
        cfg(**block)


def test_example_config_is_valid():
    from pathlib import Path

    from linux_motd.config import load_config

    load_config(str(Path(__file__).parent.parent / "examples" / "config.yaml"))


@pytest.mark.parametrize("seconds, fields", [
    (300, "*/5 * * * *"), (1800, "*/30 * * * *"), (3600, "0 */1 * * *"),
    (7200, "0 */2 * * *"), (86400, "0 0 * * *"), (2700, None), (5400, None), (18000, None),
    (90, None),
])
def test_cron_schedule_is_even_or_refused(seconds, fields):
    assert cron_schedule(seconds) == fields


def test_uneven_interval_with_cron_rejected():
    with pytest.raises(ConfigError, match="cron cannot run"):
        cfg(install={"scheduler": "cron", "refresh_interval": "45m"})


def test_colour_default_is_auto():
    assert cfg().render.color == "auto"


def test_markers_default_on():
    # Breaches must survive colour suppression in the pam hook.
    assert cfg().render.markers is True


def test_example_inventory_is_valid():
    from pathlib import Path

    from linux_fleet_common import load_inventory

    from linux_motd.planner import check_host, load_asset
    from linux_motd.template import parse

    path = Path(__file__).parent.parent / "examples" / "inventory.example.yaml"
    for host in load_inventory(str(path)):
        check_host(host, cfg(), parse(load_asset("motd.tmpl")), parse(load_asset("issue.tmpl")))
