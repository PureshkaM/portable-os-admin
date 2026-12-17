import pytest

from portable_os_admin.config import InstallConfig
from portable_os_admin.install.backends import get_backend
from portable_os_admin.install.backends.redos import RedOSInstallBackend


def test_get_backend_accepts_redos_and_refuses_debian():
    assert isinstance(get_backend("redos"), RedOSInstallBackend)
    with pytest.raises(ValueError, match="только для РЕД ОС"):
        get_backend("debian")


def test_redos_bootstrap_command():
    config = InstallConfig.create_default("stick1", "redos")
    backend = RedOSInstallBackend()
    argv = backend.bootstrap_command("/mnt/poa", config, "file:///mnt/image", config.release)
    assert argv[0] == "dnf"
    assert "--installroot" in argv
    assert "/mnt/poa" in argv


def test_chroot_setup_commands_include_account_sudo_and_system_tasks():
    config = InstallConfig.create_default("stick1", "redos")
    config.account.username = "ivanov"
    config.account.sudo = True
    config.extra_users = [{"username": "guest"}]
    config.system_tasks = ["echo hi > /etc/motd"]

    backend = RedOSInstallBackend()
    commands = backend.chroot_setup_commands("/mnt/poa", config)

    account_commands = {c[-1]: c for c in commands if c[:3] == ["chroot", "/mnt/poa", "useradd"]}
    assert set(account_commands) == {"ivanov", "guest"}
    assert all(c[c.index("-p") + 1] == "!" for c in account_commands.values())
    assert any("usermod" in c and "wheel" in c for c in commands)
    assert any("sh" in c and "-c" in c and "echo hi > /etc/motd" in c for c in commands)
    assert not any("passwd" in c and "-l" in c for c in commands)


def test_redos_uses_wheel_group_and_sshd_service():
    config = InstallConfig.create_default("stick1", "redos")
    config.account.sudo = True
    config.remote_access.enabled = True
    config.remote_access.method = "openssh"

    backend = RedOSInstallBackend()
    commands = backend.chroot_setup_commands("/mnt/poa", config)

    assert any("wheel" in c for c in commands)
    assert any("sshd" in c for c in commands)


def test_redos_leaves_the_distributions_own_repository_files_alone():
    """`@core` installs redos-release, which writes correct repository files
    and ships the signing key. Verified by unpacking that package off a RED OS
    8 image: RedOS-Base.repo and RedOS-Updates.repo, gpgcheck=1 and
    gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-RED-SOFT. Writing our own on top
    would replace something correct with something guessed."""
    config = InstallConfig.create_default("stick1", "redos")
    config.mirror = ""
    assert RedOSInstallBackend().sources_list(config, "8.0") is None


def test_the_finished_system_keeps_no_package_sources_even_with_a_mirror():
    """Зеркало нужно для сборки. Готовая система обновляется образом."""
    config = InstallConfig.create_default("stick1", "redos")
    config.mirror = "https://repo.example.org/redos"
    assert RedOSInstallBackend().sources_list(config, "8.0") is None


def test_redos_package_installs_use_the_image_not_the_host_repositories():
    """dnf runs outside the chroot with --installroot, so it does not inherit
    the target's /etc/yum.repos.d. Without being told, it reaches for the
    administrator machine's own repositories -- which answer nothing on an
    isolated network and are not the chosen image in any case. The bootstrap
    command always said this; the later package installs did not."""
    backend = RedOSInstallBackend()
    backend.bind_install_source("file:///mnt/poa-image-x", "8.0")

    argv = backend.package_install_command("/mnt/poa", ["kernel"])
    assert "--repofrompath=poa-image,file:///mnt/poa-image-x" in argv
    # `--repo` names the only repository to use, which is what restricts the
    # transaction to the image. `--disablerepo=*` used to be here as well and
    # had to go: dnf refuses the two together ("argument --repo/--repoid: not
    # allowed with argument --disablerepo"), which is what the first real
    # RED OS run died on.
    assert "--repo=poa-image" in argv
    assert not any(a.startswith("--disablerepo") for a in argv)
    # an image carries no signature; the trust anchor is the file itself
    assert "--nogpgcheck" in argv
    assert "--releasever" in argv


def test_redos_package_installs_stay_plain_when_no_source_is_bound():
    """Nothing bound means nothing to say -- the installed system's own
    configuration is then the right answer, not an invented one."""
    argv = RedOSInstallBackend().package_install_command("/mnt/poa", ["kernel"])
    assert "--repofrompath" not in " ".join(argv)


def test_a_network_mirror_is_not_marked_as_unsigned():
    backend = RedOSInstallBackend()
    backend.bind_install_source("https://repo.example.org/redos/8.0/x86_64/os", "8.0")
    argv = backend.package_install_command("/mnt/poa", ["kernel"])
    assert "--nogpgcheck" not in argv


def test_redos_installs_the_bootloader_by_copying_signed_binaries():
    """grub2-install в RHEL-семействе для EFI отключён патчем Red Hat.

    Найдено живым прогоном: команда отвечает «This utility should not be used
    for EFI platforms because it does not support UEFI Secure Boot». И это по
    существу: собранный на месте grubx64.efi неподписан, а носитель переносной
    — на машине с включённым Secure Boot он не загрузится. Подписанные shim и
    grub приходят готовыми в пакетах, и ставятся копированием.
    """
    from portable_os_admin.config import InstallConfig
    from portable_os_admin.install.backends import get_backend
    from portable_os_admin.install.disk import build_media_layout, plan_partitions

    config = InstallConfig.create_baseline("stick", "redos")
    config.release = "8.0"
    config.arch = "amd64"
    layout = build_media_layout(
        plan_partitions("/dev/sdb", config.disk), mapper_name="poa-x", mount_root="/mnt/root"
    )

    commands = [" ".join(argv) for argv in get_backend("redos").bootloader_commands(layout, config)]
    joined = "\n".join(commands)

    assert "grub2-install" not in joined, "grub2-install на EFI в РЕД ОС не работает"
    # Путь, который прошивка ищет на съёмном носителе.
    assert "EFI/BOOT/BOOTX64.EFI" in joined
    # Shim ищет grub рядом с собой.
    assert "EFI/BOOT/grubx64.efi" in joined
    # NVRAM не трогаем: запись привязала бы носитель к одной машине.
    assert "efibootmgr" not in joined


def test_the_medium_id_reaches_the_script_whole():
    """Живой прогон 16.09.2026: носитель спрашивал сервер о несуществующем
    идентификаторе и получал 403 на каждой проверке. ID с приставкой
    администратора приезжал в скрипт половиной -- его собирали обратно из
    имени dm-отображения, отрезая часть после последнего дефиса. Пока ID был
    из восьми знаков, это работало; с приставкой перестало."""
    from portable_os_admin.install.disk import build_media_layout, plan_partitions

    config = InstallConfig.create_baseline("stick", "redos")
    config.revocation.enabled = True
    config.revocation.url = "https://revoke.example.org"
    media_id = "51839da0-63dd0905"
    uuid = "0e3f1a90-1111-2222-3333-444455556666"

    layout = build_media_layout(
        plan_partitions("/dev/sdb", config.disk),
        mapper_name=f"poa-{media_id}",
        mount_root="/mnt/root",
        media_id=media_id,
    )
    layout.luks_uuid = uuid
    files = get_backend("redos").scripted_files(config, layout)
    script = files["usr/local/sbin/poa-revocation"][0]
    assert f"MEDIA_ID={media_id}" in script
    assert "MEDIA_ID=63dd0905" not in script
    # Тем же путём едет и скрипт регистрации машины -- он называет тот же ID.
    register = files["usr/local/sbin/poa-machine-register"][0]
    assert f"MEDIA_ID={media_id}" in register

    # Раскладка без поля -- как у носителей, записанных прежней версией:
    # приставка `poa-` отсекается целиком, а не режется по дефису.
    old = build_media_layout(
        plan_partitions("/dev/sdb", config.disk),
        mapper_name=f"poa-{media_id}",
        mount_root="/mnt/root",
    )
    old.luks_uuid = uuid
    old_script = get_backend("redos").scripted_files(config, old)["usr/local/sbin/poa-revocation"][0]
    assert f"MEDIA_ID={media_id}" in old_script


def test_the_distribution_keeps_the_bootloader_it_was_given():
    """Эталон не должен терять то, что нельзя восстановить.

    Уборка перед упаковкой вычищала boot/efi/EFI — то есть единственный
    загрузчик, который есть у RHEL-семейства, потому что там он приходит
    файлами в пакетах, а не собирается на месте.
    """
    from portable_os_admin.install import distribution

    joined = "\n".join(" ".join(argv) for argv in distribution.sanitise_commands("/mnt/root"))

    assert "boot/efi/EFI" not in joined, "сборка выбрасывает загрузчик из эталона"
    # А вот метка носителя на ESP уникальна и остаться не должна.
    assert "boot/efi/poa" in joined


def test_redos_does_not_put_a_rescue_initramfs_on_the_medium():
    """Второй initramfs занимает 138 МБ из 974 на разделе /boot.

    Замер на собранном носителе. Для переносного носителя аварийный образ
    бесполезен по смыслу: систему, которая не загружается, чинят не с неё же,
    а с другого носителя или из режима восстановления, который здесь свой.
    """
    from portable_os_admin.install.backends import get_backend

    backend = get_backend("redos")
    backend.image_core_packages = ("bash", "dracut-config-rescue", "systemd")

    assert "dracut-config-rescue" not in backend.core_package_names()
    assert "bash" in backend.core_package_names()


def test_grub_config_is_written_where_grub_looks_for_it():
    """Раздел EFI смонтирован в /boot/efi, а не в /boot.

    Ошибка стоила часового прогона: grub2-mkconfig отвечает «нет такого файла»
    про свой временный grub.cfg.new, и по сообщению не догадаться, что не
    найден каталог назначения.
    """
    from portable_os_admin.config import InstallConfig
    from portable_os_admin.install.backends import get_backend
    from portable_os_admin.install.disk import build_media_layout, plan_partitions

    config = InstallConfig.create_baseline("stick", "redos")
    config.release = "8.0"
    config.arch = "amd64"
    layout = build_media_layout(
        plan_partitions("/dev/sdb", config.disk), mapper_name="poa-x", mount_root="/mnt/root"
    )

    commands = [" ".join(argv) for argv in get_backend("redos").bootloader_commands(layout, config)]
    mkconfig = next(c for c in commands if "grub2-mkconfig" in c)

    assert "/boot/efi/EFI/redos/grub.cfg" in mkconfig
    assert "/boot/EFI/" not in mkconfig


def test_boot_entries_are_rewritten_for_a_separate_boot_partition():
    """Пути в записях BLS считаются от файловой системы, где лежит /boot.

    Найдено загрузкой: GRUB отвечал «file `/boot/vmlinuz-…' not found», потому
    что искал его внутри раздела /boot, где ядро лежит в корне. Записи
    написаны при сборке дистрибутива, где /boot — каталог корня (у РЕД ОС это
    раскладка по умолчанию: в anaconda.conf образа только /, /home и swap), а
    на носителе он отдельный раздел.
    """
    from portable_os_admin.config import InstallConfig
    from portable_os_admin.install.backends import get_backend
    from portable_os_admin.install.disk import build_media_layout, plan_partitions

    config = InstallConfig.create_baseline("stick", "redos")
    config.release = "8.0"
    config.arch = "amd64"
    layout = build_media_layout(
        plan_partitions("/dev/sdb", config.disk), mapper_name="poa-x", mount_root="/mnt/root"
    )

    commands = [" ".join(argv) for argv in get_backend("redos").bootloader_commands(layout, config)]
    rewrite = next(c for c in commands if "loader/entries" in c)

    assert "s|^linux /boot/|linux /|" in rewrite
    assert "s|^initrd /boot/|initrd /|" in rewrite
    # И до генерации конфигурации, а не после: иначе grub2-mkconfig прочитает
    # ещё не исправленные записи.
    assert commands.index(rewrite) < next(
        i for i, c in enumerate(commands) if "grub2-mkconfig" in c
    )


def test_kernel_parameters_reach_redos_through_the_boot_entry():
    """В RHEL-семействе командную строку несёт вариант загрузки, а не /etc/default/grub.

    Значение оттуда попадает лишь в запасную переменную kernelopts, которую
    запись со своей строкой `options` перекрывает. Поле, которое пишется
    только в /etc/default/grub, для РЕД ОС не работает вовсе.
    """
    from portable_os_admin.config import InstallConfig
    from portable_os_admin.install.backends import get_backend
    from portable_os_admin.install.disk import build_media_layout, plan_partitions

    config = InstallConfig.create_baseline("stick", "redos")
    config.release = "8.0"
    config.arch = "amd64"
    config.boot.kernel_parameters = "nomodeset console=ttyS0,115200"
    layout = build_media_layout(
        plan_partitions("/dev/sdb", config.disk), mapper_name="poa-x", mount_root="/mnt/root"
    )

    commands = "\n".join(
        " ".join(argv) for argv in get_backend("redos").bootloader_commands(layout, config)
    )
    assert "nomodeset console=ttyS0,115200" in commands
    assert "^options " in commands, "параметры дописываются не в строку options"


def test_redos_menu_does_not_wait_forever():
    """Носитель может оказаться в машине без клавиатуры.

    Меню, ждущее нажатия бесконечно, там означает «не загрузится никогда».
    """
    from portable_os_admin.config import InstallConfig
    from portable_os_admin.install.backends import get_backend
    from portable_os_admin.install.disk import build_media_layout, plan_partitions

    config = InstallConfig.create_baseline("stick", "redos")
    config.release = "8.0"
    layout = build_media_layout(
        plan_partitions("/dev/sdb", config.disk), mapper_name="poa-x", mount_root="/mnt/root"
    )

    grub = get_backend("redos").config_files(config, layout)["etc/default/grub"]
    assert f"GRUB_TIMEOUT={config.boot.menu_timeout_seconds}" in grub
    assert config.boot.menu_timeout_seconds >= 0


def test_redos_tells_the_initramfs_to_unlock_the_volume():
    """Без rd.luks.* initramfs ждёт устройство, которого без расшифровки нет.

    Найдено по последовательному порту: загрузка две минуты ждала
    /dev/disk/by-uuid/… и уходила в аварийный режим с сообщением про
    несуществующий UUID — по нему причину не угадать. В RHEL-семействе
    указание расшифровать том приходит параметром ядра (так пишет anaconda), а
    в Debian ту же роль играет cryptsetup-initramfs, читающий crypttab при
    сборке образа. Поэтому Debian загружался, а РЕД ОС нет.
    """
    from portable_os_admin.config import InstallConfig
    from portable_os_admin.install.backends import get_backend
    from portable_os_admin.install.disk import build_media_layout, plan_partitions

    config = InstallConfig.create_baseline("stick", "redos")
    config.release = "8.0"
    config.arch = "amd64"
    layout = build_media_layout(
        plan_partitions("/dev/sdb", config.disk), mapper_name="poa-abc", mount_root="/mnt/root"
    )
    layout.luks_uuid = "11111111-2222-3333-4444-555555555555"

    # Без привязки к машине разблокировкой занимается systemd-cryptsetup, и
    # узнаёт он о томе из параметров ядра.
    config.machine_binding.slots = 0
    commands = "\n".join(
        " ".join(argv) for argv in get_backend("redos").bootloader_commands(layout, config)
    )

    assert f"rd.luks.uuid={layout.luks_uuid}" in commands
    # Имя тома задаётся явно: fstab и crypttab носителя ссылаются на него.
    assert f"rd.luks.name={layout.luks_uuid}=poa-abc" in commands

    # С привязкой этих параметров быть не должно: с ними systemd-cryptsetup
    # спросит пароль сразу, как появится устройство, — задолго до хука,
    # который подставляет ключ машины, и подставлять его будет уже некуда.
    config.machine_binding.slots = 5
    bound = "\n".join(
        " ".join(argv) for argv in get_backend("redos").bootloader_commands(layout, config)
    )
    assert "rd.luks.uuid" not in bound
    assert "rd.luks.name" not in bound

    # И главное: параметры проставляются ПОСЛЕ grub2-mkconfig. Он
    # перезаписывает строку `options` в записях BLS значением
    # GRUB_CMDLINE_LINUX, и всё, что дописано раньше, теряется молча.
    config.machine_binding.slots = 0
    order = [" ".join(argv) for argv in get_backend("redos").bootloader_commands(layout, config)]
    sed_at = next(i for i, c in enumerate(order) if "rd.luks.uuid" in c)
    mkconfig_at = next(i for i, c in enumerate(order) if "grub2-mkconfig" in c)
    assert sed_at > mkconfig_at, "параметры допишутся до генерации и будут стёрты"

    # А в самом /etc/default/grub они тоже есть — оттуда их и берёт генератор.
    grub_defaults = get_backend("redos").config_files(config, layout)["etc/default/grub"]
    assert f"rd.luks.uuid={layout.luks_uuid}" in grub_defaults

    # И выбор по умолчанию задаётся номером, а не «сохранённым»: сохранённый
    # GRUB читает из `grubenv` рядом с `grub.cfg`, то есть с раздела EFI, куда
    # этот файл не попадает. Загрузка 12.09.2026 встретила человека строкой
    # «error: file `/EFI/redos/grubenv' not found» перед запросом пароля.
    assert "GRUB_DEFAULT=0" in grub_defaults
    assert "GRUB_DEFAULT=saved" not in grub_defaults

    # И дописывание не повторяет то, что генератор уже поставил. Первая версия
    # дописывала всегда, параметры оказывались в строке дважды, а dracut
    # склеивал два имени тома через пробел и искал службу, которой нет.
    append = next(c for c in order if "loader/entries" in c and "rd.luks.uuid" in c)
    assert "grep -q" in append, "дописывание не проверяет, нет ли параметров уже"


def test_the_boot_screen_is_built_only_from_plugins_the_image_carries():
    """Тема опирается на плагины, которые есть в образе, а не на удобные.

    Первая версия была написана на плагине `script` -- он даёт полный контроль
    над отрисовкой. В образе РЕД ОС его нет вовсе: там `label` и `two-step`, а
    собирать носитель из сети этот проект принципиально не умеет. Тема на
    отсутствующем плагине не загружается молча, и носитель остаётся с немым
    экраном ровно там, где должен разговаривать с человеком.

    Найдено осмотром собранного носителя 29.08.2026: в системе стояли только
    `details`, `text` и `tribar`.
    """
    from portable_os_admin.install.disk import build_media_layout, plan_partitions

    config = InstallConfig.create_default("stick", "redos")
    layout = build_media_layout(
        plan_partitions("/dev/sdb", config.disk), mapper_name="poa-abc", mount_root="/mnt/root"
    )
    files = get_backend("redos").config_files(config, layout)

    theme = files["usr/share/plymouth/themes/poa/poa.plymouth"]
    assert "ModuleName=two-step" in theme
    assert "ModuleName=script" not in theme, "плагина script нет в образе РЕД ОС"
    assert "ScriptFile" not in theme
    # Чёрный фон и белый текст -- весь вид этого экрана.
    assert "BackgroundStartColor=0x000000" in theme
    assert "BackgroundEndColor=0x000000" in theme
    assert "MessageColor=0xffffff" in theme

    # Сообщения -- под диалогом. Ключи задаются только те, что плагин читает:
    # `MessageHorizontalAlignment`/`MessageVerticalAlignment` стояли в теме и
    # не делали ничего -- `two-step` их не знает, и объяснения печатались в
    # левом верхнем углу мимо взгляда. Выяснено осмотром самого плагина
    # 31.08.2026.
    assert "MessageBelowAnimation=true" in theme
    assert "MessageHorizontalAlignment" not in theme
    assert "MessageVerticalAlignment" not in theme

    # Тема выбрана: без этого plymouth возьмёт тему дистрибутива.
    assert "Theme=poa" in files["etc/plymouth/plymouthd.conf"]

    # Шрифт назван явно. В initramfs шрифтов нет вовсе, и без имени plymouth
    # рисует прямоугольники вместо букв -- проверено осмотром 29.08.2026.
    assert "DejaVu Sans" in theme

    # А сам шрифт и плагин, рисующий текст, кладутся в initramfs руками:
    # модуль plymouth копирует `two-step.so`, но не `label.so`, и без него
    # графический режим не показывает ни строчки -- plymouth молча уходит в
    # текстовый, где кириллицы нет.
    setup = get_backend("redos").recovery_boot_files(layout, config)[
        "usr/lib/dracut/modules.d/91poa-recovery/module-setup.sh"
    ][0]
    assert "label.so" in setup
    assert "DejaVuSans.ttf" in setup
    # fontconfig: Pango в initramfs есть, а разрешать имя шрифта нечем.
    assert "/etc/fonts" in setup

    # И плагины, на которых она держится, установлены поимённо: сам `plymouth`
    # приносит только details, text и tribar.
    packages = get_backend("redos").boot_packages(config)
    assert "plymouth-plugin-two-step" in packages
    assert "plymouth-plugin-label" in packages


def test_redos_builds_a_generic_initramfs():
    """Носитель поедет на машину, которой никто не видел.

    Цена ошибки измерена: собранный по умолчанию образ РЕД ОС занял 21 МБ и не
    содержал ни usb_storage, ни uas — драйверов того самого накопителя, с
    которого он должен грузиться. Ядро не видело флешку, раздел LUKS не
    появлялся, загрузка уходила в аварийный режим, а симптом — «нет устройства
    с таким UUID» — уводил в сторону.
    """
    from portable_os_admin.install.backends import get_backend

    redos = get_backend("redos")

    redos_initramfs = " ".join(redos.initramfs_command("/mnt/root"))
    assert "--no-hostonly" in redos_initramfs

    # И путь вывода задаётся явно, а не оставляется на усмотрение dracut: тот
    # выбирает каталог по тому, что смонтировано, и при смонтированном ESP
    # уносит образ в /boot/efi/<machine-id>/<версия>/initrd. При сборке
    # дистрибутива ESP не смонтирован, при установке на носитель смонтирован --
    # и прогон 12.09.2026 умер на «Directory does not exist» после получаса
    # работы, с уже стёртым носителем.
    assert "--regenerate-all" not in redos_initramfs
    assert "/boot/initramfs-$kver.img" in redos_initramfs

    # И настройка, которая держит образ универсальным при пересборках на самом
    # носителе: без неё первое же автообновление на чужой машине сделало бы
    # носитель незагружаемым на всех остальных.
    redos_conf = redos.generic_initramfs_files()
    assert redos_conf, "РЕД ОС не закрепляет универсальность образа"
    assert "hostonly=no" in "".join(v[0] for v in redos_conf.values())


def test_the_generic_setting_reaches_the_medium():
    """Файл должен попасть на носитель, а не остаться намерением."""
    from portable_os_admin.config import InstallConfig
    from portable_os_admin.install.backends import get_backend
    from portable_os_admin.install.disk import build_media_layout, plan_partitions

    config = InstallConfig.create_baseline("stick", "redos")
    config.release = "8.0"
    layout = build_media_layout(
        plan_partitions("/dev/sdb", config.disk), mapper_name="poa-x", mount_root="/mnt/root"
    )
    scripted = get_backend("redos").scripted_files(config, layout)
    assert any("dracut.conf.d" in path for path in scripted), "настройка не пишется"


def test_labels_are_set_once_per_distribution_not_per_medium():
    """Систему разворачивают с машины, где мандатного контроля может не быть.

    Тогда файлы попадают в систему без меток, и при первой загрузке она
    замирает: «Failed to mount API filesystems. Freezing execution.» — не
    дойдя даже до служебных файловых систем.

    /.autorelabel не годится: он срабатывает после старта systemd, а без
    меток systemd не стартует. Поэтому метки ставятся при сборке дистрибутива
    — они живут в расширенных атрибутах, которые сохраняют и squashfs, и
    копирование, так что каждый носитель получает их даром.
    """
    from portable_os_admin.config import InstallConfig
    from portable_os_admin.install.backends import get_backend
    from portable_os_admin.install.disk import build_media_layout, plan_partitions

    config = InstallConfig.create_baseline("stick", "redos")
    config.release = "8.0"
    layout = build_media_layout(
        plan_partitions("/dev/sdb", config.disk), mapper_name="poa-x", mount_root="/mnt/root"
    )
    redos = get_backend("redos")

    relabel = " ".join(" ".join(argv) for argv in redos.relabel_commands("/mnt/root"))
    assert "setfiles" in relabel and "file_contexts" in relabel

    # setfiles, а не restorecon: последний разговаривает с работающим SELinux,
    # которого внутри chroot нет, и молча ничего не делает. Проверено на
    # носителе: SDDM не смог прочитать собственную конфигурацию, потому что у
    # неё не было метки.
    restore = redos.restore_labels_command("/mnt/root", ("/etc", "/boot"))
    assert restore is not None
    assert "setfiles" in " ".join(restore)
    assert "restorecon" not in " ".join(restore)

    files = redos.config_files(config, layout)
    assert "SELINUX=enforcing" in files["etc/selinux/config"]
    assert ".autorelabel" not in files, "этот путь не работает без меток"


def test_the_kernel_command_line_is_built_in_one_place():
    """Параметр, забытый в одной из копий, проявится только на живой загрузке.

    И по симптому его не найти: сегодня на это ушло два цикла. Поэтому
    командная строка собирается общим кодом, а семейства добавляют лишь то,
    чем у них сообщается о зашифрованном корне.
    """
    from portable_os_admin.config import InstallConfig
    from portable_os_admin.install.backends import get_backend
    from portable_os_admin.install.disk import build_media_layout, plan_partitions

    config = InstallConfig.create_baseline("stick", "redos")
    config.release = "8.0"
    config.boot.kernel_parameters = "intel_iommu=on"
    config.boot.menu_timeout_seconds = 3
    layout = build_media_layout(
        plan_partitions("/dev/sdb", config.disk), mapper_name="poa-x", mount_root="/mnt/root"
    )
    layout.luks_uuid = "U1"
    backend = get_backend("redos")

    grub = backend.config_files(config, layout)["etc/default/grub"]
    assert "intel_iommu=on" in grub, "параметры администратора потерялись"
    assert "GRUB_TIMEOUT=3" in grub, "таймаут меню не задан"
    # Носитель поедет на чужую машину: чужие диски в меню ему не нужны.
    assert "GRUB_DISABLE_OS_PROBER=true" in grub
    assert backend.unlock_kernel_parameters(layout)


# ----------------------------------------------------------------------
# Ожидание зашифрованных томов при загрузке
# ----------------------------------------------------------------------
def test_service_volumes_get_more_than_the_default_wait():
    """Стоимость argon2id записана сборочной машиной, а платит целевая.

    systemd ждёт устройство 90 секунд и снимает задание. Том, открытие
    которого на слабой машине занимает больше, до этого срока не успевает:
    /var/log не монтируется, auditd не стартует, и всё это выглядит как
    неверный ключ, хотя ключ верный. Замер на стенде: 164 и 206 секунд.

    Проверяются оба файла: crypttab отвечает за исходный раздел, fstab — за
    том, который из него получается. Запаса в одном без другого не хватит.
    """
    from portable_os_admin.install.backends.base import SERVICE_DEVICE_TIMEOUT
    from portable_os_admin.install.disk import build_media_layout, plan_partitions

    assert SERVICE_DEVICE_TIMEOUT > 90, "запас меньше значения systemd по умолчанию бессмыслен"

    config = InstallConfig.create_default("stick1", "redos")
    backend = get_backend("redos")
    layout = build_media_layout(
        plan_partitions("/dev/sdb", config.disk),
        mapper_name="poa-x",
        mount_root="/mnt/root",
    )
    files = backend.config_files(config, layout)
    option = f"x-systemd.device-timeout={SERVICE_DEVICE_TIMEOUT}"

    for line in files["etc/fstab"].splitlines():
        # /mnt/exchange в разметке v3 -- привязка каталога, а не том.
        if "/var/log" in line:
            assert option in line, f"том службы в fstab ждёт по умолчанию: {line}"

    for line in files["etc/crypttab"].splitlines():
        if "-logs" in line or "-exch" in line:
            assert option in line, f"том службы в crypttab ждёт по умолчанию: {line}"


def test_redos_enables_the_graphical_boot_screen():
    """Regression: `splash` писался обоим семействам, а RHEL слушает `rhgb`.

    Ценой была не заставка: без графического plymouth запрос пароля LUKS
    остаётся текстовым и **без эха**, то есть человек за носителем не видит,
    набралось ли хоть что-нибудь.
    """
    config = InstallConfig.create_default("stick", "redos")
    config.boot.quiet = True
    cmdline = get_backend("redos").kernel_cmdline(config)
    assert "rhgb" in cmdline
    assert "quiet" in cmdline

    # И заставка не зависит от `quiet`. Это две разные вещи: `quiet`
    # убирает сообщения ядра, а заставка -- то, чем носитель разговаривает
    # с человеком до загрузки системы. Пока они были связаны, графика
    # пропадала ровно тогда, когда администратор хотел видеть подробности
    # загрузки, и вместе с ней пропадал экран ввода пароля.
    config.boot.quiet = False
    verbose = get_backend("redos").kernel_cmdline(config)
    assert "rhgb" in verbose
    assert "quiet" not in verbose


def test_verbose_boot_drops_quiet_but_keeps_the_boot_screen():
    """Подробная загрузка главнее `quiet`, но заставку оставляет.

    Заставкой носитель спрашивает пароль, привязку к машине и код
    восстановления; снять её в подробном режиме значило бы снова ввести
    обратно то, что исправлено 31.08.2026: графика пропадала ровно тогда,
    когда администратор хотел видеть подробности загрузки.
    """
    config = InstallConfig.create_default("stick", "redos")
    config.boot.quiet = True
    config.boot.verbose = True
    words = get_backend("redos").kernel_cmdline(config).split()

    assert "systemd.show_status=1" in words
    assert "quiet" not in words
    assert "rhgb" in words


def test_serial_console_keeps_the_screen_as_the_main_console():
    """Regression: `console=ttyS0` для стенда уводил запрос пароля LUKS в порт.

    Ядро делает главной последнюю названную консоль, поэтому `tty0` обязана
    стоять последней -- в том числе после параметров администратора.
    """
    config = InstallConfig.create_default("stick", "redos")
    config.boot.kernel_parameters = "nomodeset"
    config.boot.serial_console = True
    words = get_backend("redos").kernel_cmdline(config).split()

    consoles = [w for w in words if w.startswith("console=")]
    assert consoles == ["console=ttyS0,115200", "console=tty0"]
    assert words.index("console=tty0") > words.index("nomodeset")
    # Без него plymouth, увидев порт, уходит в текстовый режим: квадратики
    # вместо кириллицы и невидимый запрос пароля (живая загрузка 15.09.2026).
    assert "plymouth.ignore-serial-consoles" in words
    # Порт сам по себе не отключает заставку -- это решает только verbose.
    assert "rhgb" in words

    config.boot.serial_console = False
    assert "console=" not in get_backend("redos").kernel_cmdline(config)


# ----------------------------------------------------------------------
# Чего не должно быть в базовой системе
# ----------------------------------------------------------------------
def test_redos_does_not_install_an_editor_or_a_file_manager():
    unwanted = get_backend("redos").UNWANTED_PACKAGES
    for name in ("mc", "nano", "vim-minimal", "htop"):
        assert name in unwanted, f"{name} остаётся в базовой системе"


def test_redos_filters_the_unwanted_out_of_the_images_own_core_group():
    """Список образа -- не приказ: то, что нарушает определение, отсеивается.

    Базовый набор РЕД ОС читается из comps.xml самого образа, и там эти
    пакеты названы обязательными. Фильтр существовал ради
    dracut-config-rescue; теперь он же держит и определение минимальной
    системы.
    """
    from portable_os_admin.install.backends import get_backend

    backend = get_backend("redos")
    backend.image_core_packages = ("bash", "mc", "nano", "vim-minimal", "htop", "less")

    names = backend.core_package_names()
    assert "bash" in names
    # less остаётся: его требует man-db, и сам он ничего не запускает.
    assert "less" in names
    for name in ("mc", "nano", "vim-minimal", "htop"):
        assert name not in names, f"{name} прошёл из comps образа"


# ----------------------------------------------------------------------
# Экран загрузки: облик один, рисуют его разные плагины
# ----------------------------------------------------------------------
def test_redos_uses_the_installed_two_step_plugin():
    assert get_backend("redos").PLYMOUTH_PLUGIN == "two-step"


def test_the_theme_names_the_plugin_of_its_family():
    """Тема объявляет ModuleName тот, который в этом образе есть."""
    from portable_os_admin.install.backends import get_backend

    redos_theme = get_backend("redos")._plymouth_theme()

    assert "ModuleName=two-step" in redos_theme
    assert "[two-step]" in redos_theme


def test_redos_does_not_carry_an_unused_plymouth_script():
    """Скрипт кладётся туда, где его читают, и никуда больше.

    Файл рядом с темой `two-step` был бы безвреден, но лжив: при следующем
    разборе он выглядел бы как рабочий.
    """
    from portable_os_admin.config import InstallConfig
    from portable_os_admin.install.backends import get_backend
    from portable_os_admin.install.disk import build_media_layout, plan_partitions

    config = InstallConfig.create_default("stick", "redos")
    layout = build_media_layout(
        plan_partitions("/dev/sdz", config.disk),
        mapper_name="poa-t",
        mount_root="/mnt/t",
    )
    files = get_backend("redos").config_files(config, layout)
    has_script = any(name.endswith("poa.script") for name in files)
    assert not has_script


# ----------------------------------------------------------------------
# Консоль загрузки говорит по-русски
# ----------------------------------------------------------------------
def _console_files(target_os):
    from portable_os_admin.config import InstallConfig
    from portable_os_admin.install.backends import get_backend
    from portable_os_admin.install.disk import build_media_layout, plan_partitions

    config = InstallConfig.create_default("stick", target_os)
    config.localisation.keymap = "ru"
    layout = build_media_layout(
        plan_partitions("/dev/sdz", config.disk), mapper_name="poa-t", mount_root="/mnt/t"
    )
    return get_backend(target_os).config_files(config, layout)


def test_redos_names_a_console_font_that_knows_cyrillic():
    """Шрифт консоли по умолчанию кириллицы не знает.

    Все сообщения носителя при вводе пароля написаны по-русски, а на экране
    шли сплошными блоками -- найдено прогоном 28.08.2026. Русская система
    обязана говорить по-русски с тем, кто по-английски не читает, поэтому
    перевести сообщения на английский -- не решение.

    Это запасной путь: с 31.08.2026 человек видит графический экран plymouth,
    где кириллица читается. Но plymouth выключают параметром ядра, он может не
    встать на незнакомой видеокарте, а аварийный режим рисует консолью в любом
    случае.
    """
    from portable_os_admin.install.backends import get_backend

    assert get_backend("redos").CONSOLE_FONT == "LatArCyrHeb-16"

    vconsole = _console_files("redos")["etc/vconsole.conf"]
    assert "KEYMAP=ru" in vconsole
    assert "FONT=" in vconsole, "шрифт не назван"


def test_redos_carries_the_font_files_themselves():
    """Назвать шрифт мало: в собранном корне его не было вовсе.

    Проверено осмотром 01.09.2026: каталога /usr/share/kbd/consolefonts/ в
    системе не существовало, то есть `setfont` (он в initramfs есть) кормить
    было нечем. Файлы шрифтов лежат в kbd-misc, отдельно от kbd.
    """
    from portable_os_admin.install.backends import get_backend

    names = get_backend("redos").core_package_names()
    assert "kbd-misc" in names, "шрифтов консоли нет в наборе"


def test_redos_needs_no_extra_console_files():
    """dracut читает vconsole.conf сам -- лишние файлы были бы обманом.

    Файл, который никто не читает, при следующем разборе выглядит как рабочий.
    """
    from portable_os_admin.config import InstallConfig
    from portable_os_admin.install.backends import get_backend

    config = InstallConfig.create_default("stick", "redos")
    assert get_backend("redos").console_font_files(config) == {}


# ----------------------------------------------------------------------
# sudo: ставится тогда и только тогда, когда о правах просят
# ----------------------------------------------------------------------
def _config_with_sudo(target_os, account_sudo=False, extra_sudo=False):
    from portable_os_admin.config import InstallConfig

    config = InstallConfig.create_default("stick", target_os)
    config.account.sudo = account_sudo
    if extra_sudo:
        config.extra_users = [{"username": "admin2", "sudo": True}]
    return config


def test_sudo_is_asked_for_by_the_account_or_by_an_extra_user():
    """Спрашивать надо обо всех, а не только о главной учётной записи."""
    from portable_os_admin.install.backends import get_backend

    backend = get_backend("redos")
    assert not backend.needs_sudo(_config_with_sudo("redos"))
    assert backend.needs_sudo(_config_with_sudo("redos", account_sudo=True))
    assert backend.needs_sudo(_config_with_sudo("redos", extra_sudo=True))


def test_redos_drops_sudo_and_with_it_the_editor():
    """Смысл не в одном пакете, а в том, что он за собой тянет.

    sudo требует `/usr/bin/vi`, и dnf закрывает это требование `vim-minimal`.
    Проверено сборкой 01.09.2026: mc, nano и htop из системы ушли, а
    vim-minimal вернулся именно так -- вычеркнуть его списком не вышло.
    Значит вопрос не в списке, а в том, нужен ли киоску sudo вообще.
    """
    from portable_os_admin.install.backends import get_backend

    backend = get_backend("redos")
    backend.image_core_packages = ("bash", "sudo", "kbd")

    without = backend.core_package_names(_config_with_sudo("redos"))
    assert "sudo" not in without, "sudo остался, хотя о правах никто не просит"
    assert "bash" in without

    with_sudo = backend.core_package_names(_config_with_sudo("redos", account_sudo=True))
    assert "sudo" in with_sudo, "администратор просил права, а sudo не поставлен"


def test_redos_brings_systemd_cryptsetup_with_systemd():
    """В РЕД ОС отдельного пакета systemd-cryptsetup нет."""
    config = InstallConfig.create_baseline("stick", "redos")
    assert get_backend("redos").optional_packages(config) == []


def test_a_new_slot_is_confirmed_only_after_the_whole_image_is_read():
    """verity проверяет блок при чтении: испорченный, но не прочитанный при
    загрузке блок прошёл бы подтверждение (РЕД ОС, 03.10.2026). Новый слот
    читается целиком до подтверждения; старый -- нет (зачем каждый раз)."""
    import subprocess

    backend = RedOSInstallBackend()
    files = backend.boot_ok_files()
    script = files[backend.BOOT_OK_SCRIPT][0]
    subprocess.run(["sh", "-n"], input=script.encode(), check=True)
    read = script.index("dd if=/dev/mapper/poa-root")
    assert script.index('[ "$trial" = "$slot" ]') < read < script.index("set poa_good")
    assert "exit 1" in script[read:script.index("set poa_good")]
    assert "TimeoutStartSec=" in files[backend.BOOT_OK_UNIT][0]


def test_new_slot_without_verity_device_cannot_be_committed(tmp_path):
    import subprocess
    backend = RedOSInstallBackend()
    script = backend.boot_ok_files()[backend.BOOT_OK_SCRIPT][0]
    (tmp_path/"cmdline").write_text("poa.slot=b poa.serial=2\n")
    (tmp_path/"grubenv").touch()
    tool = tmp_path/"editenv"
    tool.write_text('#!/bin/sh\nif [ "$2" = list ]; then echo poa_try=b; else echo "$*" >> "' +
                    str(tmp_path/"changes") + '" ; fi\n')
    tool.chmod(0o700)
    script = (script.replace("/proc/cmdline", str(tmp_path/"cmdline"))
              .replace("/boot/efi/EFI/poa/grubenv", str(tmp_path/"grubenv"))
              .replace("/dev/mapper/poa-root", str(tmp_path/"missing"))
              .replace("/var/lib/poa", str(tmp_path/"state"))
              .replace("/etc/poa/access.json", str(tmp_path/"access"))
              .replace(backend.GRUB_EDITENV, str(tool)).replace("logger -t poa-boot-ok", "echo"))
    result = subprocess.run(["sh"], input=script, text=True, capture_output=True)
    assert result.returncode != 0
    assert not (tmp_path/"changes").exists()
