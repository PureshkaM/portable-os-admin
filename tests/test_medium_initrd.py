"""Э2: общий initramfs и второй initrd носителя."""
from __future__ import annotations

import shutil
import subprocess

import pytest

from portable_os_admin.config.schema import InstallConfig
from portable_os_admin.errors import InstallError
from portable_os_admin.install import machine_binding, medium_initrd
from portable_os_admin.install.backends import get_backend
from portable_os_admin.install.backends.constants import RECOVERY_INITRAMFS_DIR
from portable_os_admin.install.installer import recovery_env


def _generic_boot_files() -> dict:
    config = InstallConfig.create_baseline("stick")
    backend = get_backend("redos")
    return {**backend.scripted_files(config, medium_initrd.GENERIC, overlay_root=True),
            **backend.recovery_boot_files(medium_initrd.GENERIC, config)}


def test_the_env_path_matches_the_backends():
    assert medium_initrd.RECOVERY_INITRAMFS_DIR == RECOVERY_INITRAMFS_DIR


@pytest.mark.skipif(shutil.which("cpio") is None, reason="нет cpio")
def test_the_archive_is_read_by_cpio_as_is(tmp_path):
    """Ядро и cpio читают один формат: если cpio распаковал, распакует и ядро."""
    archive = medium_initrd.medium_archive("POA_MEDIA_ID=a\n", b"\x01" * 32, "r 1\n")
    result = subprocess.run(["cpio", "-idm", "--quiet"], input=archive, cwd=tmp_path,
                            capture_output=True)
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "poa/env").read_text() == "POA_MEDIA_ID=a\n"
    assert (tmp_path / "poa/recovery_salt.bin").read_bytes() == b"\x01" * 32
    assert (tmp_path / "poa/requests").read_text() == "r 1\n"


def test_the_archive_is_reproducible():
    one = medium_initrd.medium_archive("A=1\n", b"s", "r\n")
    assert one == medium_initrd.medium_archive("A=1\n", b"s", "r\n")
    assert len(one) % 512 == 0


def test_verity_parameters_are_bound_to_the_initrd(tmp_path):
    salt, root_hash = "ab" * 32, "cd" * 32
    archive = medium_initrd.verity_parameters_archive(4097, salt, root_hash)
    initrd = tmp_path / "initrd.img"
    initrd.write_bytes(b"compressed initrd!!!")
    medium_initrd.append_archive(str(initrd), archive)

    base = b"compressed initrd!!!"
    assert initrd.read_bytes() == base + b"\0" * (-len(base) % 4) + archive
    assert f"4097 {salt} {root_hash}\n".encode("ascii") in archive
    assert medium_initrd.VERITY_PARAMETERS.lstrip("/").encode("ascii") in archive
    with pytest.raises(InstallError):
        medium_initrd.verity_parameters_archive(0, salt, root_hash)
    with pytest.raises(InstallError):
        medium_initrd.verity_parameters_archive(4097, "$untrusted", root_hash)


def test_generic_boot_scripts_know_nothing_about_a_medium():
    """Общий initramfs не должен нести ни имени тома, ни UUID, ни ID носителя:
    всё -- из /poa/env, и каждый, кто им пользуется, его читает."""
    for path, (text, _mode) in _generic_boot_files().items():
        assert "poa-poa" not in text
        uses = any(v in text for v in ("${POA_MAPPER}", "${POA_MEDIA_ID}", "${POA_LUKS_UUID}"))
        if uses:
            assert "/poa/env" in text, path


def test_generic_boot_scripts_are_valid_shell():
    for path, (text, _mode) in _generic_boot_files().items():
        if text.startswith("#!/bin/sh") or text.startswith("#!/bin/bash"):
            shell = "bash" if text.startswith("#!/bin/bash") else "sh"
            checked = subprocess.run([shell, "-n"], input=text, text=True, capture_output=True)
            assert checked.returncode == 0, (path, checked.stderr)


def test_generic_build_does_not_get_a_revocation_script_for_nobody():
    """Отзыв называет конкретный носитель -- в общий корень он не пишется."""
    config = InstallConfig.create_baseline("stick")
    config.revocation.enabled = True
    config.revocation.url = "https://revoke.example.org"
    files = get_backend("redos").scripted_files(config, medium_initrd.GENERIC, overlay_root=True)
    assert not any("revocation" in path for path in files)


def test_generic_dracut_keeps_cryptsetup_and_the_machine_key_script():
    files = _generic_boot_files()
    setup, _ = files["usr/lib/dracut/modules.d/90poa-machine/module-setup.sh"]
    assert "inst_multiple cryptsetup" in setup
    assert f"cp -a /{machine_binding.KEY_SCRIPT_PATH}" in setup
    assert files[machine_binding.KEY_SCRIPT_PATH][1] == 0o755


def test_env_names_the_volume():
    config = InstallConfig.create_baseline("stick")
    env = recovery_env(config, "ab-cd", "uuid-1", "poa-ab-cd")
    assert "POA_MAPPER=poa-ab-cd\n" in env and "POA_LUKS_UUID=uuid-1\n" in env


def test_grub_loads_the_medium_initrd_when_it_is_there():
    from portable_os_admin.install.disk import MediaLayout

    layout = MediaLayout(
        device="/dev/sdz", esp_partition="/dev/sdz1", boot_partition="/dev/sdz2",
        system_partition="/dev/sdz3", logs_partition="/dev/sdz4", images_partition="/dev/sdz5",
        mapper_name="poa-x", mapper_path="/dev/mapper/poa-x", mount_root="/mnt/x",
        esp_uuid="AAAA-BBBB", boot_uuid="b", luks_uuid="l",
        logs_luks_uuid="g", exchange_luks_uuid="e",
    )
    config = InstallConfig.create_baseline("stick")
    script = get_backend("redos").grub_config_script(layout, config, "/boot/efi/EFI/redos/grub.cfg")
    assert "initrd /slot-$poa_slot/initrd.img /poa-medium.img" in script
