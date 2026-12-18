import inspect
import os
import pytest

from portable_os_admin.config import ConfigManager, InstallConfig
from portable_os_admin.container import ContainerManager
from portable_os_admin.errors import ConfigValidationError, DeviceNotEligibleError
from portable_os_admin.install import BlockDevice, OSInstaller
from portable_os_admin.install.backends import get_backend
from portable_os_admin.install import machine_binding
from portable_os_admin.install.access.files import RUNTIME_DIR
from portable_os_admin.install.command_runner import CommandPlan
from portable_os_admin.install.kiosk.environments.mate import PANEL_LAYOUT_PATH
from portable_os_admin.install.installer import _Progress
from portable_os_admin.session import AdminSession


@pytest.fixture
def session(tmp_path):
    cm = ContainerManager()
    container = cm.create(tmp_path / "admin.container", "CorrectHorse123")
    return AdminSession(container)


@pytest.fixture
def big_removable_device():
    return BlockDevice(
        name="sdb", path="/dev/sdb", size_bytes=32_000_000_000, model="Cruzer", removable=True, mountpoints=(None,)
    )


def test_run_rejects_unvalidated_config(session, big_removable_device):
    config = InstallConfig.create_default("stick1")  # validation_status == "unchecked"
    installer = OSInstaller(session)
    with pytest.raises(ConfigValidationError):
        installer.run(big_removable_device, config, b"user-passphrase", dry_run=True)


def test_debian_configuration_is_refused_before_build_or_media_checks(session, big_removable_device, tmp_path, monkeypatch):
    config = InstallConfig.create_baseline("legacy-stick", "debian")
    config.validation_status = "valid"
    installer = OSInstaller(session)
    monkeypatch.setattr(installer, "check_possible", lambda *_args: pytest.fail("проверка устройства началась"))

    with pytest.raises(ConfigValidationError, match="РЕД ОС"):
        installer.run(big_removable_device, config, b"user-passphrase", dry_run=True)
    destination = tmp_path / "release"
    with pytest.raises(ConfigValidationError, match="РЕД ОС"):
        installer.build_distribution(config, str(destination), dry_run=True)
    assert not destination.exists()


@pytest.mark.parametrize(("path", "mode"), [
    (f"{RUNTIME_DIR}/poa_connect.py", 0o755),
    (PANEL_LAYOUT_PATH, 0o644),
])
def test_public_kiosk_directories_are_traversable_with_restrictive_umask(session, tmp_path, path, mode):
    installer = OSInstaller(session)
    root = str(tmp_path)
    previous_umask = os.umask(0o077)
    try:
        installer._write_scripted_file(
            root, path, "# generated\n", mode, CommandPlan(device=root), False, root,
        )
    finally:
        os.umask(previous_umask)

    installed = tmp_path / path
    assert installed.parent.stat().st_mode & 0o777 == 0o755
    assert installed.stat().st_mode & 0o777 == mode


def test_run_rejects_ineligible_device(session, make_employee_config):
    cfgm = ConfigManager()
    config = make_employee_config()
    cfgm.validate(config)

    tiny_device = BlockDevice(
        name="sdb", path="/dev/sdb", size_bytes=100_000_000, model="Tiny", removable=True, mountpoints=(None,)
    )
    installer = OSInstaller(session)
    with pytest.raises(DeviceNotEligibleError):
        installer.run(tiny_device, config, b"user-passphrase", dry_run=True)


def test_successful_dry_run_produces_media_and_recovery_records(session, big_removable_device, make_employee_config):
    cfgm = ConfigManager()
    config = make_employee_config()
    cfgm.validate(config)
    assert config.validation_status == "valid"

    installer = OSInstaller(session)
    result = installer.run(big_removable_device, config, b"user-passphrase-123", dry_run=True)

    assert result.media_record.target_os == "redos"
    # Первый из выданных кодов. Слот зависит от того, сколько машин разрешено:
    # они занимают начало заголовка, восстановления -- весь остаток.
    assert result.recovery_record.slot == machine_binding.recovery_keyslots(config)[0]
    assert result.recovery_record.status == "available"
    assert all(r.executed is False for r in result.plan.results)

    # records must be reflected in the session's container immediately
    assert session.container.find_media(result.media_record.media_id) is not None
    assert session.container.find_recovery(result.media_record.media_id, 7) is not None


def _plan_argvs(session, make_employee_config, target_os="redos", image_path=""):
    cfgm = ConfigManager()
    config = make_employee_config("stick1", target_os)
    cfgm.validate(config)
    device = BlockDevice(
        name="sdb", path="/dev/sdb", size_bytes=32_000_000_000, model="Cruzer", removable=True,
        mountpoints=(),
    )
    result = OSInstaller(session).run(
        device, config, b"user-passphrase-123", image_path=image_path, dry_run=True
    )
    return [r.argv for r in result.plan.results], result


def test_target_system_is_actually_written_onto_the_medium(session, make_employee_config):
    """Regression test for the defect that made this project useless in practice.

    The original pipeline formatted the LUKS container and then bootstrapped
    the OS into `/mnt/poa-install-<id>` without ever opening that container or
    mounting anything there -- so the base system landed in a directory on the
    administrator's own machine and the medium stayed empty.

    С Э10 (02.10.2026) установка с образа -- сборка дистрибутива и запись: система
    ставится пакетами в корень сборки, упаковывается в образ, и уже образ
    ложится на открытый и смонтированный том носителя. Цепочка та же по смыслу:
    открыть -> создать ФС -> смонтировать -> только потом класть систему.
    """
    argvs, _ = _plan_argvs(session, make_employee_config)
    flat = [" ".join(a) for a in argvs]

    bootstrap_idx = next(i for i, a in enumerate(argvs) if "dnf" in a)
    squash_idx = next(i for i, a in enumerate(argvs) if a[0] == "mksquashfs")
    open_idx = next(i for i, a in enumerate(argvs) if a[0] == "cryptsetup" and "luksOpen" in a)
    mapper = argvs[open_idx][3]
    mkfs_idx = next(i for i, a in enumerate(argvs) if a[0] == "mkfs.ext4" and a[-1].endswith(mapper))
    mount_idx = next(
        i for i, a in enumerate(argvs)
        if a[0] == "mount" and any(part.endswith(mapper) for part in a[1:])
    )
    image_idx = next(i for i, a in enumerate(argvs)
                     if i > mount_idx and any("squashfs" in part for part in a) and a[0] in ("cp", "dd", "sh"))
    # собрать -> упаковать -> открыть том -> ФС -> смонтировать -> положить образ
    assert bootstrap_idx < squash_idx < open_idx < mkfs_idx < mount_idx < image_idx

    # a bootable result needs a kernel, an initramfs that can unlock the root,
    # and a bootloader -- debootstrap/dnf install none of the three
    assert any("kernel" in f for f in flat)
    assert any("cryptsetup" in f and "dnf" in f for f in flat)
    assert any("dracut" in f for f in flat)
    assert any("grub2-efi" in f for f in flat)

    # and it needs to know what to mount at boot -- written onto the medium
    mount_root = argvs[mount_idx][-1]
    assert any(f.startswith("<write-file>") and f.endswith("/etc/fstab") for f in flat[mount_idx:])
    assert any(f.startswith("<write-file>") and f.endswith("/etc/crypttab") for f in flat[mount_idx:])
    assert mount_root


def test_dangling_resolver_symlink_is_removed_before_it_is_written(session, make_employee_config):
    """На РЕД ОС /etc/resolv.conf -- ссылка на стаб systemd-resolved, которого в
    неподнятом корне не существует, и запись по ней падает с «no such file or
    directory», указывая на файл, хотя каталог на месте.

    Проверяется именно путь установки на носитель: в сборке дистрибутива `rm -f`
    стоял с 27.08.2026, а сюда тот же код скопировали руками и без него. Прогон
    12.09.2026 умер на этом на шаге 11 из 19, когда носитель был уже стёрт.
    """
    argvs, _ = _plan_argvs(session, make_employee_config)
    flat = [" ".join(a) for a in argvs]

    write = next(
        line for line in flat
        if line.startswith("<write-file> ") and line.endswith("/etc/resolv.conf")
    )
    removal = "rm -f " + write.split(" ", 1)[1]
    assert removal in flat, "resolv.conf пишется, но висячая ссылка перед этим не снесена"
    assert flat.index(removal) < flat.index(write)


def test_install_labels_the_whole_tree_on_the_rhel_family(session, make_employee_config):
    """Метки мандатного контроля ставятся по всему корню, а не по нескольким
    каталогам.

    Система разворачивается с машины администратора, где SELinux нет вовсе, и
    файлы приезжают без меток. Проверено на носителе, собранном 12.09.2026: у
    `/etc/passwd` метка есть (его дописывает установщик и метит самопроверка), а
    у `/usr/lib/systemd/systemd` и `/bin/bash` нет ни одной. При
    `SELINUX=enforcing` systemd с непомеченным `/usr` не стартует: загрузка
    дошла до регистрации машины и осталась чёрным экраном на восемнадцать
    минут.
    """
    argvs, _ = _plan_argvs(session, make_employee_config, target_os="redos")
    flat = [" ".join(a) for a in argvs]

    labelling = [line for line in flat if "setfiles" in line]
    assert labelling, "метки не расставляются вовсе"
    assert any("file_contexts /" in line for line in labelling), (
        "проход идёт по отдельным каталогам, а по всему дереву — нет"
    )


def test_everything_opened_by_the_install_is_released_afterwards(session, make_employee_config):
    """A medium left mounted cannot be safely unplugged, and a LUKS mapping left
    open collides with the next install."""
    argvs, _ = _plan_argvs(session, make_employee_config)
    mount_targets = [a[-1] for a in argvs if a[0] == "mount"]
    umounted = [a[-1] for a in argvs if a[0] == "umount"]

    for target in mount_targets:
        assert target in umounted, f"{target} mounted but never unmounted"
    assert any(a[0] == "cryptsetup" and "luksClose" in a for a in argvs)


def test_fstab_and_crypttab_reference_uuids_not_device_names(session):
    """The whole point is a medium that boots on a machine it was not built on,
    where /dev/sdX ordering is different."""
    from portable_os_admin.install.backends import get_backend
    from portable_os_admin.install.disk import build_media_layout, plan_partitions

    config = InstallConfig.create_default("stick1")
    layout = build_media_layout(plan_partitions("/dev/sdb", config.disk), "poa-abc", "/mnt/poa-abc")
    layout.root_uuid = "11111111-1111-1111-1111-111111111111"
    layout.boot_uuid = "22222222-2222-2222-2222-222222222222"
    layout.esp_uuid = "3333-4444"
    layout.logs_uuid = "55555555-5555-5555-5555-555555555555"
    layout.exchange_uuid = "66666666-6666-6666-6666-666666666666"
    layout.luks_uuid = "77777777-7777-7777-7777-777777777777"

    files = get_backend("redos").config_files(config, layout)
    fstab = files["etc/fstab"]
    assert "/dev/sd" not in fstab
    assert f"UUID={layout.root_uuid}\t/\t" in fstab
    assert "/boot/efi" in fstab
    assert f"UUID={layout.luks_uuid}" in files["etc/crypttab"]
    assert "poa-abc" in files["etc/crypttab"]


def test_locked_account_still_gets_a_way_to_log_in(session):
    """The account password is deliberately locked (the LUKS passphrase is the
    only front-door secret), so without autologin the booted medium would show
    a login prompt nobody can satisfy."""
    from portable_os_admin.install.backends import get_backend
    from portable_os_admin.install.disk import build_media_layout, plan_partitions

    config = InstallConfig.create_default("stick1")
    config.account.username = "portable"
    layout = build_media_layout(plan_partitions("/dev/sdb", config.disk), "poa-abc", "/mnt/poa-abc")
    files = get_backend("redos").config_files(config, layout)

    autologin = files["etc/systemd/system/getty@tty1.service.d/autologin.conf"]
    assert "--autologin portable" in autologin


def test_foreign_architecture_is_refused_only_when_the_machine_cannot_do_it(session, make_employee_config, monkeypatch, tmp_path):
    """Building for another architecture is allowed -- every chroot step runs
    under the emulator, which was verified by running it. What must still fail,
    and fail *before* the medium is erased, is starting on a machine where no
    emulator is registered: there the install would die with "Exec format
    error" deep inside a bootstrap, with the previous contents already gone."""
    import platform

    from portable_os_admin.errors import InstallError
    from portable_os_admin.install import emulation

    config = make_employee_config()
    config.arch = "amd64" if platform.machine() in ("aarch64", "arm64") else "arm64"
    ConfigManager().validate(config)
    device = BlockDevice(
        name="sdb", path="/dev/sdb", size_bytes=32_000_000_000, model="Cruzer", removable=True, mountpoints=()
    )
    # an empty directory stands in for a machine with no registrations at all
    monkeypatch.setattr(emulation, "BINFMT_DIR", str(tmp_path))
    with pytest.raises(InstallError, match="qemu-user-static"):
        OSInstaller(session).run(device, config, b"user-passphrase-123", dry_run=True)


def test_the_log_volume_is_encrypted_and_formatted_inside(session, make_employee_config):
    """The same shape of defect as the original one: a partition can be
    LUKS-formatted and then have its filesystem written onto the *raw*
    partition, which silently destroys the header and leaves an unusable
    volume. Order and target are what this pins down."""
    argvs, _ = _plan_argvs(session, make_employee_config)

    def device_of(argv):
        # cryptsetup takes options before the device, so the position varies
        return next(part for part in argv if part.startswith("/dev/"))

    formatted = [device_of(a) for a in argvs if a[0] == "cryptsetup" and "luksFormat" in a]
    # the system volume plus the log volume (разметка v3: тома обмена нет)
    assert len(formatted) == 2

    opened = {a[3]: device_of(a) for a in argvs if a[0] == "cryptsetup" and "luksOpen" in a}
    service_mappers = [name for name in opened if name.endswith(("-logs", "-exch"))]
    assert service_mappers == [m for m in service_mappers if m.endswith("-logs")] and \
        len(service_mappers) == 1, "log volume is not opened, or an exchange volume came back"

    for mapper in service_mappers:
        partition = opened[mapper]
        assert partition in formatted, f"{mapper} opened on a partition that was never encrypted"
        open_idx = next(i for i, a in enumerate(argvs) if a[0] == "cryptsetup" and "luksOpen" in a and a[3] == mapper)
        mkfs_idx = next(
            i for i, a in enumerate(argvs) if a[0].startswith("mkfs") and a[-1] == f"/dev/mapper/{mapper}"
        )
        assert open_idx < mkfs_idx, f"{mapper}: filesystem made before the volume was opened"
        # and never onto the bare partition, which would wipe the LUKS header
        assert not any(a[0].startswith("mkfs") and a[-1] == partition for a in argvs)


def test_each_service_volume_also_holds_the_administrator_key(session, make_employee_config):
    """Two keyslots per service volume is the whole mechanism: the medium opens
    them from a key file on its own encrypted root, the administrator opens
    them with a key that exists only in the administrator container."""
    argvs, _ = _plan_argvs(session, make_employee_config)
    added = [a for a in argvs if a[0] == "cryptsetup" and "luksAddKey" in a]
    # По одному administrator-ключу на каждый служебный том плюс коды
    # восстановления на системном: их столько, сколько keyslot остаётся после
    # слотов машин, потому что каждый расходуется безвозвратно.
    recovery = len(machine_binding.recovery_keyslots(make_employee_config()))
    assert len(added) == recovery + 1  # служебный том один -- журналы


def test_the_boot_key_file_lands_on_the_encrypted_root(session, make_employee_config):
    """It must be inside the LUKS root -- reachable only after the user's
    passphrase has already unlocked it -- and readable by root alone."""
    argvs, result = _plan_argvs(session, make_employee_config)
    flat = [" ".join(a) for a in argvs]
    key_writes = [line for line in flat if line.startswith("<write-file>") and "etc/poa/service.key" in line]
    assert key_writes, "no key file written; the medium could not open its own volumes at boot"

    # Первой строкой с этим путём стоит удаление ключа из корня сборки
    # (дистрибутив не несёт ключей) -- нужна именно запись на носитель.
    entry = next(r for r in result.plan.results
                 if r.argv[0] == "<write-file>" and "etc/poa/service.key" in " ".join(r.argv))
    assert entry.argv[1].endswith("/etc/poa/service.key")


def test_crypttab_opens_the_service_volumes_from_that_key_file(session):
    from portable_os_admin.install.backends import get_backend
    from portable_os_admin.install.disk import build_media_layout, plan_partitions

    config = InstallConfig.create_default("stick1")
    layout = build_media_layout(plan_partitions("/dev/sdb", config.disk), "poa-abc", "/mnt/poa-abc")
    layout.luks_uuid = "11111111-1111-1111-1111-111111111111"
    layout.logs_luks_uuid = "22222222-2222-2222-2222-222222222222"
    crypttab = get_backend("redos").config_files(config, layout)["etc/crypttab"]

    lines = [line for line in crypttab.splitlines() if line and not line.startswith("#")]
    assert len(lines) == 2
    # the root still asks a human; the service volumes never do
    assert lines[0].split("\t")[2] == "none"
    for line in lines[1:]:
        assert line.split("\t")[2] == "/etc/poa/service.key"
        # a damaged service volume must not strand the user in an emergency
        # shell they have no password for
        assert "nofail" in line


def test_the_medium_record_keeps_the_key_and_the_volume_uuids(session, make_employee_config):
    """Without these the volumes can never be opened from an administrator
    machine again -- there is no second copy of that key anywhere."""
    import base64

    _, result = _plan_argvs(session, make_employee_config)
    record = result.media_record
    assert record.service_key_b64
    assert len(base64.b64decode(record.service_key_b64)) >= 32
    assert record.logs_luks_uuid
    assert not record.exchange_luks_uuid  # разметка v3: тома обмена нет


def test_service_volumes_are_closed_when_the_install_ends(session, make_employee_config):
    argvs, _ = _plan_argvs(session, make_employee_config)
    opened = {a[3] for a in argvs if a[0] == "cryptsetup" and "luksOpen" in a}
    closed = {a[-1] for a in argvs if a[0] == "cryptsetup" and "luksClose" in a}
    assert opened <= closed, f"left open: {opened - closed}"


def test_installing_from_the_network_needs_a_repository_and_a_release(session, make_employee_config):
    """A local image is the intended source; the network is the fallback. It
    has to be chosen deliberately -- an empty image plus an empty mirror is a
    mistake, and saying so beats debootstrap failing on an empty URL."""
    from portable_os_admin.errors import InstallError
    from portable_os_admin.install.image_source import MountedImage

    installer = OSInstaller.__new__(OSInstaller)
    installer._progress = _Progress(None)
    config = make_employee_config()
    config.mirror = ""

    with pytest.raises(InstallError, match="сетевого репозитория"):
        installer._prepare_source(
            MountedImage("/nonexistent.iso", mountpoint="/mnt/poa-image-test"),
            "",
            config,
            get_backend(config.target_os),
            dry_run=False,
        )


def test_installing_from_the_network_uses_the_configured_mirror(session, make_employee_config):
    from portable_os_admin.install.image_source import MountedImage

    installer = OSInstaller.__new__(OSInstaller)
    installer._progress = _Progress(None)
    config = make_employee_config()
    config.mirror = "https://mirror.example.org/redos/8.0/x86_64/os"
    config.release = "8.0"

    release, source = installer._prepare_source(
        MountedImage("/nonexistent.iso", mountpoint="/mnt/poa-image-test"),
        "",
        config,
        get_backend(config.target_os),
        dry_run=False,
    )
    assert source == "https://mirror.example.org/redos/8.0/x86_64/os"
    assert release == "8.0"


def test_without_an_image_the_release_has_to_come_from_the_configuration(session, make_employee_config):
    """With an image the release is read off it, which is what keeps version
    numbers out of configurations. Without one there is nowhere else to get it,
    so the configuration must say -- and if it does not, that is worth an error
    rather than an empty suite name handed to debootstrap."""
    from portable_os_admin.errors import InstallError
    from portable_os_admin.install.image_source import MountedImage

    installer = OSInstaller.__new__(OSInstaller)
    installer._progress = _Progress(None)
    config = make_employee_config()
    config.mirror = "https://mirror.example.org/redos/8.0/x86_64/os"
    config.release = ""

    with pytest.raises(InstallError, match="выпуск"):
        installer._prepare_source(
            MountedImage("/nonexistent.iso", mountpoint="/mnt/poa-image-test"),
            "",
            config,
            get_backend(config.target_os),
            dry_run=False,
        )


@pytest.mark.parametrize("release", ["8.0", "8.0c"])
def test_redos_certified_network_source_requires_an_image(make_employee_config, release):
    from portable_os_admin.errors import InstallError
    from portable_os_admin.install.image_source import MountedImage

    installer = OSInstaller.__new__(OSInstaller)
    installer._progress = _Progress(None)
    config = make_employee_config(target_os="redos")
    config.release = release
    config.mirror = "https://mirror.yandex.ru/redos/8.0c/x86_64/os/"

    with pytest.raises(InstallError, match="доверенный установочный образ"):
        installer._prepare_source(
            MountedImage("", mountpoint="/mnt/poa-image-test"), "", config, get_backend("redos"), dry_run=False
        )


def test_the_iso_is_visible_before_installing_configured_packages(session, make_employee_config):
    argvs, _ = _plan_argvs(session, make_employee_config, image_path="/images/redos.iso")
    bind = next(a for a in argvs if a[0] == "mount" and "--bind" in a and "poa-image-" in a[-1])
    assert bind[-1].endswith(bind[-2])
    install = next(i for i, a in enumerate(argvs) if a[0] == "dnf" and "install" in a and "mate-calc" in a)
    assert argvs.index(bind) < install


def test_medium_is_not_reported_as_erased_when_nothing_was_written(session, make_employee_config):
    """Regression: the interface announced an erased medium on every failure.

    Several failures land before the first write -- a device too small, an
    image of the wrong family or architecture, no emulator registered for the
    target. Telling an administrator their stick was wiped when it was intact
    costs them the data they then do not try to recover.
    """
    cfgm = ConfigManager()
    config = make_employee_config()
    cfgm.validate(config)

    tiny_device = BlockDevice(
        name="sdb", path="/dev/sdb", size_bytes=100_000_000, model="Tiny", removable=True,
        mountpoints=(None,),
    )
    installer = OSInstaller(session)
    assert installer.medium_modified is False

    with pytest.raises(DeviceNotEligibleError):
        installer.run(tiny_device, config, b"user-passphrase", dry_run=True)

    assert installer.medium_modified is False, "носитель объявлен изменённым, хотя запись не начиналась"


def test_a_dry_run_never_claims_the_medium_was_touched(session, big_removable_device, make_employee_config):
    cfgm = ConfigManager()
    config = make_employee_config()
    cfgm.validate(config)

    installer = OSInstaller(session)
    installer.run(big_removable_device, config, b"user-passphrase-123", dry_run=True)

    assert installer.medium_modified is False


def test_a_slow_medium_is_given_time_to_answer_a_probe():
    """Проба blkid не должна убивать развёртывание таймаутом.

    Найдено живым прогоном: развёртывание падало на шаге 12 из 14, после часа
    записи, потому что `_read_output` жёстко задавал 30 секунд. Проба
    читающая, но читает она носитель, в очередь которого ещё сливаются
    гигабайты записанного, и на дешёвой флешке чтение встаёт за этой
    очередью.
    """
    from portable_os_admin.install import installer as installer_module

    assert installer_module.PROBE_TIMEOUT >= 600


def test_teardown_waits_for_the_volume_instead_of_giving_up_silently(tmp_path, monkeypatch):
    """Прерванный прогон не должен оставлять открытый том.

    Прежняя уборка делала `umount -l` и сразу `luksClose`: ленивое
    размонтирование отцепляет точку сразу, но том освобождается, только когда
    допишется кэш — на медленном носителе это минуты. Закрытие натыкалось на
    «устройство занято», ошибка съедалась, и от прогона оставался открытый
    /dev/mapper, из-за которого следующий запуск отказывался работать.
    """
    from portable_os_admin.install import installer as installer_module

    assert installer_module.TEARDOWN_CLOSE_ATTEMPTS * installer_module.TEARDOWN_CLOSE_PAUSE >= 60

    source = inspect.getsource(installer_module.OSInstaller._teardown)
    # Обычное размонтирование первым, ленивое — только запасным путём.
    assert '["umount", mountpoint]' in source
    assert source.index('["umount", mountpoint]') < source.index('["umount", "-l", mountpoint]')
    # И кэш выгоняется до того, как что-то размонтируется.
    assert source.index('["sync"]') < source.index('["umount", mountpoint]')


def test_an_abort_stops_the_running_command_and_refuses_the_next(tmp_path):
    """Прерывание должно доходить до запущенного процесса, а не только до экрана.

    Раньше остановить начатую запись было нечем: CommandRunner не хранил
    ссылку на дочерний процесс, и единственным способом оставалось закрыть
    программу целиком.
    """
    from portable_os_admin.errors import InstallError
    from portable_os_admin.install.command_runner import (
        CommandPlan,
        CommandRunner,
        InstallAborted,
    )

    runner = CommandRunner()
    plan = CommandPlan(device="/dev/null")

    runner.abort()
    assert runner.aborted is True

    # После прерывания следующая команда не начинается вовсе.
    with pytest.raises(InstallAborted):
        runner.run(["true"], plan, dry_run=False, confirm_device="/dev/null")

    # И это отдельный тип, а не «ошибка команды»: обходиться с ним надо иначе.
    assert issubclass(InstallAborted, InstallError)


def test_filesystems_are_made_readable_by_the_target_not_just_by_this_machine():
    """Форматирует одна система, а читать будет другая.

    Найдено загрузкой: Debian trixie (e2fsprogs 1.47) включает по умолчанию
    orphan_file, а e2fsck из РЕД ОС 8 (1.46) о такой возможности не знает и
    отказывается проверять раздел — «has unsupported feature(s): FEATURE_C12,
    fsck failed with exit status 12». systemd после этого не монтирует корень
    и уходит в аварийный режим, хотя сама файловая система исправна.

    Требование общее для обоих семейств, поэтому проверяется на уровне
    установщика, а не бэкенда.
    """
    from portable_os_admin.install import installer as installer_module

    assert "^orphan_file" in installer_module.CONSERVATIVE_EXT4_FEATURES
    assert "^metadata_csum_seed" in installer_module.CONSERVATIVE_EXT4_FEATURES

    source = inspect.getsource(installer_module.OSInstaller)
    made = [line for line in source.splitlines() if "mkfs.ext4" in line]
    assert made, "файловые системы больше не создаются — тест потерял смысл"
    for line in made:
        assert '"-O", ext4_features' in line, (
            "раздел создаётся с возможностями по умолчанию: " + line.strip()
        )


_PUBLIC_KEY = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MCowBQYDK2VwAyEAVDgvWTswVDgvWTswVDgvWTswVDgvWTswVDgvWTswVDg=\n"
    "-----END PUBLIC KEY-----\n"
)


def _revoking_config(make_employee_config):
    config = make_employee_config()
    config.revocation.enabled = True
    config.revocation.url = "https://revoke.example.org"
    ConfigManager().validate(config)
    return config


def test_the_install_path_writes_the_revocation_key(session, big_removable_device, make_employee_config):
    """Оба пути записи носителя обязаны положить ключ ресурса отзыва.

    До 13.09.2026 его писал только путь развёртывания. Носитель, собранный
    «Установкой ОС», уезжал со службой отзыва, скриптом и адресом ресурса -- и
    без ключа: проверка при каждой загрузке писала «нет открытого ключа» и
    выходила. Найдено осмотром собранного носителя, не тестом.
    """
    config = _revoking_config(make_employee_config)
    session.container.data.revocation_public_key_pem = _PUBLIC_KEY

    result = OSInstaller(session).run(
        big_removable_device, config, b"user-passphrase-123", dry_run=True
    )

    written = [r.argv[1] for r in result.plan.results if r.argv[0] == "<write-file>"]
    assert any(path.endswith("etc/poa/revocation.pub") for path in written), (
        "носитель уезжает с проверкой отзыва, но без ключа, которым её проверять"
    )


def test_a_container_without_the_resource_key_refuses_to_write_a_medium(
    session, big_removable_device, make_employee_config
):
    """Молчаливый носитель хуже отказа: он выглядит защищённым и не проверяет
    ничего."""
    config = _revoking_config(make_employee_config)

    with pytest.raises(Exception) as error:
        OSInstaller(session).run(
            big_removable_device, config, b"user-passphrase-123", dry_run=True
        )
    assert "ресурс" in str(error.value).lower()


def test_the_medium_gets_the_revocation_service_switched_on(session, big_removable_device, make_employee_config):
    """Файлы без автозапуска -- это проверка, которой не бывает.

    Носитель РЕД ОС 14.09.2026 уехал со скриптом отзыва и открытым ключом, но
    без ссылки в multi-user.target.wants: служба не запускалась ни разу, и в
    журнале носителя не было ни строчки. Включение живёт там же, где запись
    файлов, и потому одинаково работает на обоих путях.
    """
    config = _revoking_config(make_employee_config)
    session.container.data.revocation_public_key_pem = _PUBLIC_KEY

    result = OSInstaller(session).run(
        big_removable_device, config, b"user-passphrase-123", dry_run=True
    )

    # С 1.1.0 службу запускает таймер -- раз в пять минут, -- поэтому в
    # автозапуск ставится он.
    links = [
        " ".join(r.argv) for r in result.plan.results
        if r.argv[0] == "ln" and "poa-revocation.timer" in " ".join(r.argv)
    ]
    assert links, "опрос сервера отзыва не включается на носителе"
    assert any("timers.target.wants" in line for line in links)


def test_every_medium_gets_its_own_device_key(session, big_removable_device, make_employee_config):
    """Закрытая часть -- на носитель, открытая -- в запись носителя.

    Без ключа носителя сервер отвечает на его запрос 403, и сеанс киоска не
    открывается никогда.
    """
    config = _revoking_config(make_employee_config)
    session.container.data.revocation_public_key_pem = _PUBLIC_KEY

    installer = OSInstaller(session)
    result = installer.run(big_removable_device, config, b"user-passphrase-123", dry_run=True)

    written = [r.argv[1] for r in result.plan.results if r.argv[0] == "<write-file>"]
    assert any(path.endswith("etc/poa/device.key") for path in written), (
        "носитель уезжает без ключа, которым подписывает запрос серверу"
    )
    assert len(installer._device_public_key_b64) == 44

    second = OSInstaller(session)
    second.run(big_removable_device, config, b"user-passphrase-123", dry_run=True)
    assert second._device_public_key_b64 != installer._device_public_key_b64


def test_host_binds_into_the_chroot_do_not_propagate_back_to_the_host():
    """Без `--make-rslave` всё, что монтируется и размонтируется под
    `<root>/dev`, уходит на `/dev` машины: у стенда так пропал `/dev/pts`
    (03.10.2026). Рабом становится каждая привязка хостового каталога, и до
    того, как под ней что-то смонтировано."""
    from types import SimpleNamespace

    installer = OSInstaller.__new__(OSInstaller)
    calls = []
    installer._run = lambda argv, *a, **kw: calls.append(argv)
    state = SimpleNamespace(mounts=[])
    installer._mount_pseudo_filesystems("/b/root", state, None, False, "/b/root")
    installer._bind_image_into("/b/root", "file:///mnt/poa-image-1", state, None, False, "/b/root")
    mounts = [c for c in calls if c[0] == "mount"]
    for index, argv in enumerate(mounts):
        if "--bind" in argv:
            assert mounts[index + 1] == ["mount", "--make-rslave", argv[-1]]
    dev = mounts.index(["mount", "--make-rslave", "/b/root/dev"])
    assert dev < mounts.index(["mount", "--bind", "/dev/pts", "/b/root/dev/pts"])


def test_changed_disk_stops_the_deployment_before_partitioning(session, make_employee_config, monkeypatch):
    from dataclasses import replace
    from unittest.mock import Mock
    from portable_os_admin.install.devices import DeviceLister

    device = BlockDevice("sdb", "/dev/sdb", 32_000_000_000, "Test", True, (), diskseq=21, mounts_known=True)
    installer = OSInstaller(session)
    installer._progress = Mock()
    monkeypatch.setattr("portable_os_admin.install.installer.busy_holders", lambda path: [])
    monkeypatch.setattr(DeviceLister, "describe", lambda self, path: replace(device, diskseq=22))
    monkeypatch.setattr(installer.disk_manager, "apply", Mock())

    with pytest.raises(DeviceNotEligibleError):
        installer._prepare_medium(device, make_employee_config(), Mock(), b"test", Mock(), Mock(), False, device.path)
    installer.disk_manager.apply.assert_not_called()
    assert not installer.medium_modified


def test_token_release_keeps_its_identity_and_never_logs_the_pin(session, big_removable_device, make_employee_config):
    from dataclasses import replace
    from portable_os_admin.errors import InstallError

    token = replace(big_removable_device, token_serial="49426e48")
    config = _revoking_config(make_employee_config)
    session.container.data.revocation_public_key_pem = _PUBLIC_KEY
    installer = OSInstaller(session)
    result = installer.run(token, config, b"example-PIN", dry_run=True)
    assert result.media_record.token_serial == token.token_serial
    assert len(installer._identity.token_nonce) == 64
    assert "example-PIN" not in repr(result)
    with pytest.raises(InstallError, match="Рутокен"):
        installer.run(replace(token, token_serial="unknown"), config, b"example-PIN", dry_run=True)
    assert not installer.medium_modified


def test_ext4_parameters_are_probed_before_wiping_and_only_unknown_orphan_is_omitted(monkeypatch):
    from pathlib import Path
    from types import SimpleNamespace
    from portable_os_admin.install import installer as module

    calls = []
    def probe(argv, **kwargs):
        assert "-n" in argv and "-F" in argv and kwargs["env"]["LC_ALL"] == "C"
        assert Path(argv[-1]).is_file() and not argv[-1].startswith("/dev/")
        calls.append(argv[-2])
        unsupported = "^orphan_file" in argv[-2]
        return SimpleNamespace(returncode=int(unsupported),
                               stderr="Invalid filesystem option set: ^orphan_file" if unsupported else "")

    monkeypatch.setattr(module.subprocess, "run", probe)
    assert module._ext4_features() == "^metadata_csum_seed"
    assert calls == [module.CONSERVATIVE_EXT4_FEATURES, "^orphan_file", "^metadata_csum_seed"]
    monkeypatch.setattr(module.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=0))
    assert module._ext4_features() == module.CONSERVATIVE_EXT4_FEATURES
    monkeypatch.setattr(module.subprocess, "run", lambda *a, **k: SimpleNamespace(returncode=1, stderr="I/O error"))
    with pytest.raises(module.InstallError, match="Носитель не изменён"):
        module._ext4_features()
    source = inspect.getsource(module.OSInstaller._prepare_medium)
    assert source.index("_ext4_features()") < source.index("recheck_for_write") < source.index("Очистка носителя")
