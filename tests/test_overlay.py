"""Система на носителе как сжатый образ плюс слой изменений.

Свойство, которое эти проверки защищают, — не «файлы на месте», а «носитель
загрузится и его базу нельзя изменить незаметно». Ошибка здесь стоит
незагружающегося носителя, а это тот отказ, который нельзя починить на месте.
"""
from __future__ import annotations

from portable_os_admin.install import overlay


def _redos_boot_script(mapper_name: str) -> str:
    return overlay.boot_script(
        mapper_name, overlay.ROOTMNT_DRACUT,
        mount_container=True, selinux=True, use_dmsetup=True,
    )


def test_the_image_is_copied_as_one_file():
    """Вся выгода в том, что запись последовательная.

    Прежняя раскладка писала 4,32 ГБ миллионом мелких файлов и шла втрое
    медленнее потолка носителя. Здесь один файл на 1,56 ГиБ.
    """
    argv = overlay.copy_image_command("/dist/rootfs.squashfs", "/mnt/container")

    assert argv[0] == "cp"
    assert argv[-1] == f"/mnt/container/{overlay.SYSTEM_IMAGE}"
    assert "/dist/rootfs.squashfs" in argv


def test_overlay_needs_its_working_directory_prepared():
    """workdir обязан лежать на той же ФС, что и upperdir, и быть пустым.

    Иначе монтирование откажет, и сообщение об этом не назовёт причину.
    """
    commands = [" ".join(argv) for argv in overlay.prepare_commands("/mnt/container")]
    image, upper, work = overlay.container_paths("/mnt/container")

    assert any(upper in c for c in commands)
    assert any(work in c for c in commands)
    # Оба — внутри контейнера, то есть на одной файловой системе.
    assert upper.startswith("/mnt/container/") and work.startswith("/mnt/container/")
    # Верхний слой получает метку мандатного контроля сразу при создании.
    # Корень собранного overlay берёт инод отсюда, и без метки он выходит
    # `unlabeled_t`: прогон 12.09.2026 показал носитель, доходящий до
    # graphical.target, где ни одна служба не запускается.
    assert any("setfattr" in c and upper in c for c in commands), (
        "верхний слой остаётся без метки SELinux"
    )
    assert image == "/mnt/container/" + overlay.SYSTEM_IMAGE


def test_labels_are_written_through_the_upper_layer_not_the_overlay():
    """По overlay метки не ложатся, и молча.

    `setfiles`, запущенный по собранному корню, пропускает такую файловую
    систему и выходит с нулём. Прогон 12.09.2026: ни fstab, ни crypttab, ни
    настройка автовхода SDDM метки не получили, носитель встал на экране входа,
    и в журнале установки не было ни строчки. Поэтому метится слой изменений
    напрямую -- он на обычном ext4, -- а `-r` отбрасывает префикс при сверке с
    политикой.
    """
    from portable_os_admin.install.backends import get_backend

    argv = get_backend("redos").restore_labels_command(
        "/mnt/root", ("/etc",), upper="/mnt/poa-upper"
    )
    joined = " ".join(argv)
    assert "-r /mnt/poa-upper" in joined, "метки снова ставятся сквозь overlay"
    assert "/mnt/poa-upper/etc" in joined


def test_the_lower_layer_is_mounted_read_only():
    """База неизменяема — на этом держится весь смысл схемы."""
    argv = overlay.lower_mount_command("/mnt/container")

    assert "squashfs" in argv
    options = argv[argv.index("-o") + 1]
    assert "ro" in options.split(",")


def test_the_working_overlay_is_assembled_from_all_three_layers():
    argv = overlay.mount_command("/mnt/container", "/mnt/root")
    options = argv[argv.index("-o") + 1]

    assert "lowerdir=" in options and "upperdir=" in options and "workdir=" in options
    assert argv[-1] == "/mnt/root"
    assert "overlay" in argv


def test_the_boot_script_refuses_instead_of_booting_half_a_system():
    """Отказ должен быть громким.

    Если overlay не собрался, оставить контейнер корнем нельзя: система из
    одного файла system.squashfs не загрузится, а понять это по симптомам
    почти невозможно.
    """
    script = _redos_boot_script("poa-abc123")

    assert "exit 1" in script
    for step in ("не смонтировать контейнер", "не подключить образ системы", "не собрать overlay"):
        assert step in script, f"нет внятного отказа: {step}"
    # Проверяется, что том вообще открыт, до всего остального.
    assert script.index("/dev/mapper/poa-abc123") < script.index("mount -t squashfs")


def test_the_boot_script_keeps_the_container_reachable():
    """На контейнере лежат и образ, и слой изменений.

    Размонтировать его нельзя, пока система работает, поэтому он переносится
    внутрь собранного корня.
    """
    script = _redos_boot_script("poa-abc123")

    move_container = f'mount --move "$container" "$NEWROOT{overlay.CONTAINER_MOUNT}"'
    assert move_container in script
    # Нижний слой -- тоже, и это стоило целого прогона 11.09.2026. Носитель
    # доходил до graphical.target, после чего каждая служба падала с кодом 127,
    # включая journald: overlay держится на смонтированном squashfs, а тот
    # оставался в initramfs. Записи в верхний слой шли, уже открытые файлы
    # работали, а любой новый exec из /usr получал "файла нет".
    move_lower = f'mount --move "$lower" "$NEWROOT{overlay.LOWER_MOUNT}"'
    assert move_lower in script, "образ системы не переносится в новый корень"
    # Сперва нижний слой, потом контейнер: оба лежат в /run/poa, и перенос
    # родителя раньше ребёнка оставил бы ребёнка за бортом.
    assert script.index(move_lower) < script.index(move_container)


def test_the_root_is_not_described_in_fstab():
    """Корень собран до того, как fstab прочитан.

    Запись о нём заставила бы systemd перемонтировать то, чего в его
    понимании не существует.
    """
    assert overlay.fstab_rows() == []


def test_the_dracut_hook_uses_the_root_path_and_verity_verifier(layout):
    """Dracut ждёт собранный корень в `$NEWROOT`."""
    from portable_os_admin.install.backends import get_backend

    redos = get_backend("redos").overlay_boot_files(layout)
    red_script = redos["usr/lib/dracut/modules.d/50poa-overlay/poa-overlay-hook.sh"][0]

    assert "$NEWROOT" in red_script and "$rootmnt" not in red_script
    assert "lowerdir=$medium:$lower" in red_script
    assert "dmsetup --readonly --noudevsync create" in red_script


def test_the_kernel_modules_are_put_into_the_image_explicitly(layout):
    """Dracut не включает модули, которые не нужны при сборке на ext4."""
    from portable_os_admin.install.backends import get_backend

    files = get_backend("redos").overlay_boot_files(layout)
    setup = files["usr/lib/dracut/modules.d/50poa-overlay/module-setup.sh"][0]
    drivers = next(line.split()[1:] for line in setup.splitlines() if line.strip().startswith("instmods "))
    assert {"overlay", "squashfs", "loop", "dm-verity"} <= set(drivers)

    # dracut не включает модуль просто потому, что он есть.
    conf = files["etc/dracut.conf.d/50-poa-overlay.conf"][0]
    assert "add_dracutmodules" in conf


# ----------------------------------------------------------------------
# Развёртывание: система кладётся образом, а не деревом
# ----------------------------------------------------------------------
import pytest


@pytest.fixture
def session(tmp_path):
    from portable_os_admin.container import ContainerManager
    from portable_os_admin.session import AdminSession

    return AdminSession(ContainerManager().create(tmp_path / "admin.container", "CorrectHorse123"))


@pytest.fixture
def kiosk_config():
    from portable_os_admin.config import ConfigManager, InstallConfig
    from portable_os_admin.config.schema import KioskConfig

    config = InstallConfig.create_baseline("kiosk-stick")
    config.packages = ["mate-calc"]
    config.kiosk = KioskConfig(enabled=True)
    ConfigManager().validate(config)
    return config


@pytest.fixture
def big_device():
    from portable_os_admin.install import BlockDevice

    return BlockDevice(
        name="sdb", path="/dev/sdb", size_bytes=32_000_000_000, model="Cruzer",
        removable=True, mountpoints=(None,),
    )


@pytest.fixture
def layout():
    from portable_os_admin.config import InstallConfig
    from portable_os_admin.install.disk import build_media_layout, plan_partitions

    config = InstallConfig.create_default("stick")
    return build_media_layout(
        plan_partitions("/dev/sdz", config.disk), mapper_name="poa-abc123", mount_root="/mnt/poa"
    )


def _deployed_commands(session, config, device, tmp_path):
    """Команды развёртывания из собранного дистрибутива, без записи на диск."""
    from portable_os_admin.install import distribution
    from portable_os_admin.install.installer import OSInstaller

    directory = tmp_path / "dist"
    directory.mkdir()
    archive = directory / distribution.ARCHIVE_NAME
    archive.write_bytes(b"not a real image")
    metadata = distribution.DistributionMetadata.for_config(
        config, release=config.release, arch="x86_64", rootfs_bytes=1024, emulated=False
    )
    metadata.has_bootloader = True
    metadata.sha256 = distribution.sha256_of(str(archive))
    metadata.generic_initramfs, metadata.verity, metadata.verity_root_hash = (
        True, distribution.VERITY_NAME, "ab" * 32)
    metadata.release_serial = 1_800_000_000
    distribution.write_metadata(str(directory), metadata)
    distribution.sign_distribution(str(directory), session.container.admin_secret)

    result = OSInstaller(session).deploy_distribution(
        device, str(directory), b"user-passphrase", dry_run=True, confirm_device="/dev/sdb"
    )
    return [" ".join(r.argv) for r in result.plan.results]


def test_the_system_reaches_the_medium_as_one_file(session, kiosk_config, big_device, tmp_path):
    """Один файл вместо миллиона -- ради этого overlay и делался.

    Замер, из-за которого: тестовая флешка держит 2,9 МБ/с последовательной
    записи, а раскладка распакованным деревом шла 0,49--0,88 МБ/с. Здесь
    проверяется, что на носитель уходит именно образ, а дерево не
    раскладывается вовсе.
    """
    commands = _deployed_commands(session, kiosk_config, big_device, tmp_path)

    # Разметка v3: образ и дерево dm-verity -- в слот A раздела образов.
    assert any(c.startswith("cp ") and c.endswith("-images/slot-a/rootfs.squashfs") for c in commands), (
        "образ системы не кладётся в слот"
    )
    assert any(c.startswith("cp ") and c.endswith("-images/slot-a/rootfs.verity") for c in commands), (
        "дерево dm-verity не кладётся рядом с образом"
    )
    assert not any(c.startswith("cp -a") for c in commands), (
        "система всё ещё раскладывается деревом"
    )


def test_the_root_is_an_overlay_over_the_image(session, kiosk_config, big_device, tmp_path):
    """Корень собирается поверх образа, и порядок сборки -- единственно верный.

    Нижний слой подключается раньше overlay, а том смонтирован как контейнер
    ещё раньше: overlay держит нижний слой, нижний слой -- петлевое
    устройство, петля -- файл в контейнере.
    """
    commands = _deployed_commands(session, kiosk_config, big_device, tmp_path)

    container = next(i for i, c in enumerate(commands) if c.endswith("-container"))
    lower = next(i for i, c in enumerate(commands) if "-t squashfs" in c)
    root = next(i for i, c in enumerate(commands) if c.startswith("mount -t overlay"))
    assert container < lower < root, "порядок сборки корня нарушен"
    assert "lowerdir=" in commands[root] and "upperdir=" in commands[root]


def test_the_medium_learns_to_assemble_that_root_at_boot(kiosk_config, layout):
    """Носитель должен уметь собрать этот корень сам, без машины администратора.

    Хуки initramfs пишутся только при развёртывании: в эталонном корне
    дистрибутива им делать нечего -- там ещё нет ни тома, ни имени его
    отображения. Проверяется, что при развёртывании они на носитель попадают,
    а при сборке дистрибутива -- нет.
    """
    from portable_os_admin.install.backends import get_backend

    backend = get_backend("redos")
    # overlay_root=True -- это и есть «корень собран из образа». Носитель с
    # обычным корнем таких хуков не получает: см. соседний тест.
    deployed = backend.scripted_files(kiosk_config, layout, overlay_root=True)
    built = backend.scripted_files(kiosk_config, None, overlay_root=True)

    assert any("poa-overlay" in path for path in deployed), (
        "носитель не получает хуков, собирающих корень"
    )
    assert not any("poa-overlay" in path for path in built), (
        "хуки попали в эталонный корень, где нет ни тома, ни его имени"
    )


def test_the_image_cannot_be_turned_off_any_more(session, kiosk_config, big_device, tmp_path):
    """Разметка v3 (Э3b): система -- только образ под dm-verity. Прежний
    выключатель `disk.system_image` читается у старых конфигураций и ни на что
    не влияет: дерево не поместилось бы в зашифрованный том и не проверялось
    бы verity."""
    kiosk_config.disk.system_image = False
    commands = _deployed_commands(session, kiosk_config, big_device, tmp_path)
    assert any(c.startswith("mount -t overlay") for c in commands)

def test_the_boot_menu_is_written_by_us_when_the_root_is_an_image(layout):
    """`grub2-mkconfig` запрашивает устройство корня, которого у overlay нет."""
    from portable_os_admin.config import InstallConfig
    from portable_os_admin.install.backends import get_backend

    config = InstallConfig.create_default("stick")
    layout.boot_uuid = "1111-2222"
    backend = get_backend(config.target_os)
    commands = backend.bootloader_commands(layout, config, overlay_root=True)
    joined = "\n".join(" ".join(command) for command in commands)

    assert "grub2-mkconfig" not in joined, "зовётся генератор, который тут не работает"
    assert "1111-2222" in joined, "меню не находит /boot по UUID"
    assert backend.overlay_root_arguments(layout) in joined, "в меню нет описания корня"


def test_the_boot_arguments_defer_root_mounting_to_the_dracut_hook(layout):
    """`root=` заставил бы systemd монтировать контейнер до хука dracut."""
    from portable_os_admin.install.backends import get_backend

    redos = get_backend("redos").overlay_root_arguments(layout)
    assert redos == "rd.poa.overlay=1", "признак корня из образа назван иначе"
    assert "root=" not in redos, "в командной строке dracut не должно быть root="


def test_the_distributions_own_generator_stays_for_the_plain_root(layout):
    """Без образа всё как было: конфигурацию собирает сам дистрибутив.

    Свой `grub.cfg` -- вынужденная мера для overlay, а не улучшение вообще:
    там, где штатный генератор работает, он и остаётся, потому что знает про
    своё семейство больше, чем мы.
    """
    from portable_os_admin.config import InstallConfig
    from portable_os_admin.install.backends import get_backend

    config = InstallConfig.create_default("stick")

    redos = " ".join(" ".join(c) for c in get_backend("redos").bootloader_commands(layout, config))

    assert "grub2-mkconfig" in redos


def test_the_menu_finds_the_kernel_by_name_on_the_medium(layout):
    """Имя ядра программа не знает и не выдумывает -- ищет на месте.

    С Э4 поиск -- при записи слота: самое новое ядро образа и его initramfs
    ложатся в слот под постоянными именами, и меню их не ищет вовсе. Без ядра
    или initramfs запись слота останавливается, а не пишет пустой слот.
    """
    from portable_os_admin.install.installer import slot_files_script

    script = slot_files_script("/run/poa/lower/boot", "/mnt/x/boot/slot-a")
    assert "sort -V | tail -n 1" in script, "берётся не последняя версия ядра"
    assert "initramfs-$v.img" in script, "скрипт не находит initramfs ядра РЕД ОС"
    assert "exit 1" in script
    assert script.endswith('cp "$i" "/mnt/x/boot/slot-a/initrd.img"')

def test_what_the_image_keeps_on_the_service_volumes_is_carried_onto_them(
    session, kiosk_config, big_device, tmp_path
):
    """Пустой раздел не должен накрывать то, что лежит в образе.

    Дважды пройденные грабли, теперь с третьей стороны. При раскладке деревом
    их обходили порядком: /boot и том журналов подключали до копирования, и
    файлы ложились уже на них. При системе из образа порядок обратный по
    необходимости -- корня до сборки overlay не существует, -- и обойти
    нечем: ядро с initramfs лежат внутри образа, а раздел /boot приходит
    пустым и прячет их.

    Запись на настоящую флешку 09.09.2026 остановилась именно на этом:
    генератор меню не нашёл в /boot ни одного ядра, потому что видел пустой
    раздел. То же самое ждало /var/log -- каталоги auditd и прочих служб
    остались бы в образе, а том журналов пришёл бы пустым.
    """
    commands = _deployed_commands(session, kiosk_config, big_device, tmp_path)

    mounted_boot = next(i for i, c in enumerate(commands) if c.rstrip().endswith("/boot"))
    copied = [i for i, c in enumerate(commands)
              if "/run/poa/lower" in c and ("cp -a" in c or "slot-a/vmlinuz" in c)]
    assert copied, "содержимое образа не переносится на служебные разделы"
    assert min(copied) > mounted_boot, "перенос идёт до подключения разделов"

    joined = "\n".join(commands[i] for i in copied)
    assert "slot-a" in joined, "ядро остаётся спрятанным под пустым /boot"
    assert "/var/log/." in joined, "каталоги служб остаются в образе"

    # И всё это -- до меню загрузчика, которому эти файлы нужны (initramfs с
    # Э2 общий и на записи не собирается).
    menu = next(i for i, c in enumerate(commands) if "grub.cfg" in c and "/run/poa/lower" not in c)
    assert max(copied) < menu, "образ переносится после того, как его содержимое уже понадобилось"


def test_the_encrypted_root_is_named_in_the_initramfs_explicitly(layout):
    """Без привязки к машине dracut должен открыть том по UUID и имени."""
    from portable_os_admin.config import InstallConfig
    from portable_os_admin.install.backends import get_backend

    config = InstallConfig.create_default("stick")
    config.machine_binding.slots = 0
    layout.luks_uuid = "aaaa-bbbb"
    backend = get_backend(config.target_os)

    args = backend.unlock_kernel_parameters(layout, config)
    assert f"rd.luks.uuid={layout.luks_uuid}" in args
    assert f"rd.luks.name={layout.luks_uuid}={layout.mapper_name}" in args

    crypttab = backend._crypttab(layout, config)
    root_line = next(line for line in crypttab.splitlines() if layout.mapper_name in line)

    assert "luks" in root_line and "discard" in root_line, "прежние опции корня потеряны"


def test_the_medium_gets_the_scripts_that_could_not_be_in_the_image(
    session, kiosk_config, big_device, tmp_path
):
    """Развёртывание добавляет персональный initrd к общему initramfs РЕД ОС."""
    written = _deployed_commands(session, kiosk_config, big_device, tmp_path)

    # С Э2 хуки, собирающие корень, -- в образе (общий initramfs); носителю
    # пишется только его второй initrd с данными носителя.
    assert any(c.endswith("/boot/poa-medium.img") for c in written), (
        "второй initrd носителя не пишется"
    )
    assert not any("poa-overlay-hook.sh" in c for c in written), (
        "хуки с данными носителя заслонили бы общие из образа"
    )
    # А то, что и так лежит в образе, второй раз не пишется.
    assert not any("poa-kiosk-apply" in c for c in written), (
        "образ переписывается поверх самого себя"
    )


def test_the_boot_script_has_two_forms_for_moving_mounts():
    script = _redos_boot_script("poa-abc123")

    move_at = script.index('mount -o move "$lower"')
    long_at = script.index('mount --move "$lower"')
    assert move_at < long_at, "короткая форма должна идти первой, длинная -- запасной"


def test_the_container_is_mounted_writable_before_the_overlay():
    """Хук подключает том с постоянным состоянием в режиме записи."""
    script = _redos_boot_script("poa-abc123")

    mount = 'mount /dev/mapper/poa-abc123 "$container"'
    assert script.index(mount) < script.index("lowerdir="), "контейнер нужен до сборки overlay"


def test_dracut_is_told_that_our_root_is_legal(layout):
    """Модуль объявляет корень `poa:` своим — иначе dracut его не примет.

    Без такого объявления dracut отвечает, что не знает, как обращаться с
    заданным корнем, и уходит в аварийную оболочку ещё до монтирования.
    Заодно объявляется ожидание устройства: зашифрованный том появляется
    позже, а без ожидания очередь initramfs закончится раньше него.
    """
    from portable_os_admin.install.backends import get_backend

    files = get_backend("redos").overlay_boot_files(layout)
    parse = files["usr/lib/dracut/modules.d/50poa-overlay/poa-overlay-parse.sh"][0]

    assert "rootok=1" in parse, "корень не объявлен законным"
    assert "wait_for_dev" in parse, "устройство корня не ожидается"
    assert "rd.poa.overlay" in parse, "разбирается не наш признак"
    assert "/etc/cmdline.d" in parse, "корень не объявлен там, где его увидит dracut"
    assert layout.mapper_name in parse, "ожидается не тот том"


def test_the_dracut_hook_builds_the_root_instead_of_replacing_it(layout):
    """Хук монтирует контейнер сам и встаёт на место монтирования корня.

    Прежняя версия ждала уже смонтированный корень и подменяла его в
    `pre-pivot`. На dracut до `pre-pivot` дело не доходило: корень
    размонтировал и забраковал штатный модуль `rootfs-block` (загрузка
    РЕД ОС + KDE 10.09.2026, «Can't mount root filesystem»).
    """
    from portable_os_admin.install.backends import get_backend

    files = get_backend("redos").overlay_boot_files(layout)
    setup = files["usr/lib/dracut/modules.d/50poa-overlay/module-setup.sh"][0]
    hook = files["usr/lib/dracut/modules.d/50poa-overlay/poa-overlay-hook.sh"][0]

    assert "inst_hook mount 90" in setup, "хук не встаёт на монтирование корня"
    assert "pre-pivot" not in setup, "остался хук, до которого загрузка не доходит"
    assert f"mount /dev/mapper/{layout.mapper_name}" in hook, "контейнер не монтируется"
    assert 'mount -o move "$NEWROOT"' not in hook, "хук всё ещё переносит чужое монтирование"


def test_the_dracut_hook_does_not_leave_strict_mode_behind(layout):
    """`set -u` в хуке dracut остаётся включённым и после него.

    Хуки исполняются через `.`, то есть в оболочке самого dracut. Строгий
    режим пережил бы наш скрипт и уронил бы чужой код на первой необъявленной
    переменной — отказ выглядел бы как поломка dracut, без всякой связи с
    нами.
    """
    from portable_os_admin.install.backends import get_backend

    hook = get_backend("redos").overlay_boot_files(layout)[
        "usr/lib/dracut/modules.d/50poa-overlay/poa-overlay-hook.sh"
    ][0]

    assert "set -u" not in hook, "строгий режим утечёт в оболочку dracut"
    assert "return 0" in hook, "чужой корень не пропускается без выхода из dracut"
    assert "rd.poa.overlay" in hook, "хук не проверяет, что корень собирает он"


def test_the_overlay_scripts_stay_off_a_plain_root(kiosk_config, layout):
    """Хук сборки слоёв нужен только загрузке с корнем из образа."""
    from portable_os_admin.install.backends import get_backend

    backend = get_backend(kiosk_config.target_os)
    path = "usr/lib/dracut/modules.d/50poa-overlay/poa-overlay-hook.sh"

    assert path not in backend.scripted_files(kiosk_config, layout)
    assert path in backend.scripted_files(kiosk_config, layout, overlay_root=True)


def test_the_script_checks_both_lower_layers_before_it_mounts_the_root():
    """Сборка корня начинается после проверки образа и слоя носителя."""
    script = _redos_boot_script("poa-abc123")

    verified = script.index("dmsetup --readonly --noudevsync create")
    medium = script.index('[ -d "$medium" ]')
    mount = script.index("mount -t overlay")
    assert verified < medium < mount


# -- LIVE-2.0, этап Э3: корень в оперативной памяти ---------------------------
def test_upper_layer_lives_in_ram_and_vanishes_at_shutdown():
    script = _redos_boot_script("poa-root")
    assert "mount -t tmpfs" in script and f"size={overlay.RW_SIZE}" in script
    assert 'upper="$rw/upper"' in script and 'work="$rw/work"' in script


def test_medium_layer_sits_between_tmpfs_and_the_image():
    script = _redos_boot_script("poa-root")
    assert 'lowerdir=$medium:$lower' in script, "слой носителя должен лежать над образом"
    assert f'medium="$container/{overlay.MEDIUM_DIR}"' in script


def test_tmpfs_is_moved_into_the_new_root_like_the_lower_layer():
    """Иначе -- та же поломка 11.09.2026: overlay держится на смонтированном
    в initramfs, и каждый новый exec получает ENOENT."""
    script = _redos_boot_script("poa-root")
    move_rw = script.index(f'mount --move "$rw" "$NEWROOT{overlay.RW_MOUNT}"')
    move_container = script.index(f'mount --move "$container" "$NEWROOT{overlay.CONTAINER_MOUNT}"')
    assert move_rw < move_container


def test_only_the_listed_state_survives_and_is_seeded_from_the_system():
    script = _redos_boot_script("poa-root")
    assert script.count("mount -o bind") == len(overlay.STATE_BINDS) + 1
    assert 'mount -o bind "$state/rudesktop" "$profile" || fail' in script
    assert 'cp -a "$profile' not in script
    for name, path in overlay.STATE_BINDS:
        copy = f'cp -a "$NEWROOT/{path}/." "$state/{name}/"'
        bind = f'mount -o bind "$state/{name}" "$NEWROOT/{path}"'
        assert script.index(copy) < script.index(bind)
    assert "--bind" not in script, "BusyBox в initramfs не знает длинных опций"


def test_root_label_is_set_before_mounting_the_root():
    script = _redos_boot_script("poa-root")
    label = f'setfattr -n security.selinux -v "{overlay.ROOT_CONTEXT}" "$upper"'
    assert script.index(label) < script.index("mount -t overlay")


def test_state_directories_are_created_and_labelled_at_deploy():
    commands = overlay.prepare_commands("/mnt/container")
    for name, _ in overlay.STATE_BINDS:
        assert ["mkdir", "-p", f"/mnt/container/{overlay.STATE_DIR}/{name}"] in commands
    labels = overlay.state_label_commands("/mnt/container", "/mnt/root")
    assert len(labels) == len(overlay.STATE_BINDS)
    assert all("getfattr" in c[2] and "setfattr" in c[2] for c in labels)


def test_interrupted_recovery_needs_proof_of_consumption(tmp_path):
    import subprocess

    marker = tmp_path / ".applying-3"
    ready = tmp_path / "recovery-3"
    marker.write_text("demo 3 1000 123\n")
    shell = overlay.recovery_check() + r'''
POA_RECOVERY_FIRST=3 POA_RECOVERY_LAST=31 POA_MEDIA_ID=demo
cryptsetup() {
    [ "$1" = luksDump ] && [ "$2" = disk ] || return 1
    printf '%s\n' "$header"
}
poa_finish_recovery "$dir" disk
'''
    # На macOS утилиты mv и sync не имеют ключей GNU.
    shell = 'mv() { shift; command mv "$@"; }\nsync() { :; }\n' + shell
    def verify(header):
        import os
        return subprocess.run(["sh", "-c", shell], env=dict(os.environ, dir=str(tmp_path), header=header)).returncode
    ok = "Version: 2\nKeyslots:\n  0: luks2"
    for bad in ("", "Version: 2", ok + "\n  3: luks2"):
        assert verify(bad) != 0 and marker.exists() and not ready.exists()
    assert verify(ok) == 0 and ready.is_file() and not marker.exists()
    assert verify(ok) == 0 and ready.read_text() == "demo 3 1000 123\n"
