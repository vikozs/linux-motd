"""Detection parsing, hook selection, and backup manifest semantics."""

import json

from linux_motd.backup import BackedUpFile, Manifest
from linux_motd.detect import parse_detect

RHEL9 = """
distro_id=rhel
version_id=9.4
pretty=Red Hat Enterprise Linux 9.4 (Plow)
id_like=fedora
kernel=5.14.0-427.el9.x86_64
arch=x86_64
init=systemd
timers=1
selinux=enforcing
pam_motd_dir=1
update_motd_dir=0
free_kb_var=524288
"""

RHEL7 = """
distro_id=centos
version_id=7
pretty=CentOS Linux 7 (Core)
id_like=rhel fedora
init=systemd
timers=1
selinux=permissive
pam_motd_dir=0
update_motd_dir=0
free_kb_var=100000
"""

UBUNTU = """
distro_id=ubuntu
version_id=22.04
pretty=Ubuntu 22.04.3 LTS
id_like=debian
init=systemd
timers=1
selinux=disabled
pam_motd_dir=0
update_motd_dir=1
distro_script=00-header:755
distro_script=10-help-text:755
distro_script=50-motd-news:644
free_kb_var=900000
"""


def test_rhel_family_detected():
    facts = parse_detect(RHEL9)
    assert facts.family == "rhel"
    assert facts.version_id == "9.4"
    assert facts.selinux == "enforcing"


def test_centos_maps_to_rhel_family():
    assert parse_detect(RHEL7).family == "rhel"


def test_ubuntu_maps_to_debian_family():
    assert parse_detect(UBUNTU).family == "debian"


def test_selinux_disabled_is_exact_not_substring():
    # 'Disabled' must not be matched by a naive search for 'able'.
    facts = parse_detect("selinux=disabled\n")
    assert facts.selinux == "disabled"


def test_rhel9_uses_one_mechanism():
    # "both" prints the whole banner twice at an interactive login.
    assert parse_detect(RHEL9).recommended_hook() == "pam"


def test_rhel7_falls_back_to_profile():
    # No motd.d support in that pam version.
    assert parse_detect(RHEL7).recommended_hook() == "profile"


def test_ubuntu_uses_pam_because_it_executes_hooks():
    assert parse_detect(UBUNTU).recommended_hook() == "pam"


def test_rhel7_does_not_claim_pam_support():
    assert parse_detect(RHEL7).supports("pam") is False


def test_profile_is_always_supported():
    for raw in (RHEL9, RHEL7, UBUNTU):
        assert parse_detect(raw).supports("profile") is True


def test_distro_scripts_collected_with_modes():
    facts = parse_detect(UBUNTU)
    assert facts.distro_motd_scripts["/etc/update-motd.d/00-header"] == "755"
    assert facts.distro_motd_scripts["/etc/update-motd.d/50-motd-news"] == "644"


def test_distro_scripts_produce_a_warning():
    # These run in addition to ours, so the banner doubles unless disabled.
    facts = parse_detect(UBUNTU)
    assert any("update-motd.d" in w for w in facts.warnings)


def test_foreign_management_recorded():
    facts = parse_detect("foreign=/etc/motd:cloud-init\n")
    assert facts.foreign_managed == ["/etc/motd:cloud-init"]


def test_sshd_banner_file_recorded():
    facts = parse_detect(
        "sshd_banner=/etc/issue.net\nsshd_banner_file=/etc/ssh/sshd_config.d/50-banner.conf\n"
    )
    assert facts.sshd_banner == "/etc/issue.net"
    assert facts.sshd_banner_file.endswith("50-banner.conf")


def test_unknown_distro_warns_and_falls_back():
    facts = parse_detect("distro_id=plan9\n")
    assert facts.family == "unknown"
    assert facts.recommended_hook() == "profile"
    assert any("unrecognised distribution" in w for w in facts.warnings)


def test_malformed_free_space_does_not_crash():
    assert parse_detect("free_kb_var=notanumber\n").free_kb_var is None


def test_full_var_is_not_unknown():
    assert parse_detect("free_kb_var=0\n").free_kb_var == 0


def test_family_compares_whole_words():
    assert parse_detect("distro_id=solus\n").family == "unknown"
    assert parse_detect("distro_id=opensuse-leap\nid_like=suse opensuse\n").family == "suse"
    assert parse_detect("distro_id=ol\nid_like=fedora\n").family == "rhel"


def test_installed_cloud_init_is_mentioned():
    assert any("cloud-init" in w for w in parse_detect("manager=cloud-init\n").warnings)


# ---------------------------------------------------------------------------
# Manifest
# ---------------------------------------------------------------------------


def make_manifest() -> Manifest:
    return Manifest(
        tool_version="1.0.0",
        build_stamp="test",
        host="web01",
        taken_at="2026-07-30T09:00:00+00:00",
        generation="2026-07-30T090000Z",
        selinux="enforcing",
        files=[
            BackedUpFile(path="/etc/motd", existed=True, sha256="abc",
                         mode="644", owner="root:root", backup="etc/motd"),
            BackedUpFile(path="/etc/motd.d/50-linux-motd", existed=False),
        ],
        distro_script_modes={"/etc/update-motd.d/00-header": "755"},
    )


def test_manifest_round_trips():
    original = make_manifest()
    restored = Manifest.from_json(original.to_json())
    assert restored.host == "web01"
    assert len(restored.files) == 2
    assert restored.files[1].existed is False


def test_manifest_records_absent_files_explicitly():
    # Rollback must DELETE these, not just skip them. This is the linux-harden
    # sysctl bug: restoring only what existed leaves new files behind.
    payload = json.loads(make_manifest().to_json())
    absent = [f for f in payload["files"] if not f["existed"]]
    assert absent and absent[0]["path"] == "/etc/motd.d/50-linux-motd"


def test_manifest_carries_distro_script_modes():
    payload = json.loads(make_manifest().to_json())
    assert payload["distro_script_modes"]["/etc/update-motd.d/00-header"] == "755"


def test_manifest_records_selinux_state():
    assert json.loads(make_manifest().to_json())["selinux"] == "enforcing"
