"""Целостность загрузчика и initramfs (задача 13).

Проверяется то, ради чего механизм существует: подмена файла, исполняемого
до расшифровки корня, должна быть замечена. Всё остальное здесь -- свойства,
без которых эта проверка ничего не стоит: подпись описи, вложенные точки
монтирования и честное поведение на носителе, записанном раньше.
"""
from __future__ import annotations

import pytest

from portable_os_admin.install import integrity


@pytest.fixture
def medium(tmp_path):
    """Незашифрованная часть носителя: ESP смонтирован внутрь /boot."""
    boot = tmp_path / "boot"
    esp = boot / "efi"
    (esp / "EFI" / "BOOT").mkdir(parents=True)
    (esp / "EFI" / "BOOT" / "BOOTX64.EFI").write_bytes(b"shim")
    (esp / "EFI" / "BOOT" / "grubx64.efi").write_bytes(b"grub")
    (boot / "vmlinuz-6.12").write_bytes(b"kernel")
    (boot / "initramfs-6.12.img").write_bytes(b"initramfs" * 1000)
    return {"boot": str(boot), "esp": str(esp)}


def test_a_replaced_initramfs_is_noticed(medium):
    """То, ради чего всё это написано.

    Подменённый initramfs спрашивает пароль ровно так же, как настоящий, и
    запоминает его. До 01.09.2026 такая подмена не обнаруживалась ничем.
    """
    before = integrity.collect(medium)

    initramfs = f"{medium['boot']}/initramfs-6.12.img"
    with open(initramfs, "wb") as handle:
        handle.write(b"initramfs" * 999 + b"stealer!!")

    difference = integrity.compare(before, integrity.collect(medium))

    assert not integrity.is_intact(difference)
    assert difference["changed"] == ["boot:initramfs-6.12.img"]
    assert "изменено файлов: 1" in integrity.describe(difference)


def test_an_untouched_medium_is_reported_as_such(medium):
    """Ложная тревога здесь дороже, чем кажется: администратор перестанет
    верить проверке раньше, чем она пригодится."""
    before = integrity.collect(medium)
    difference = integrity.compare(before, integrity.collect(medium))

    assert integrity.is_intact(difference)
    assert "не изменялись" in integrity.describe(difference)


def test_a_file_brought_from_outside_is_noticed(medium):
    """Лишний файл на ESP -- это принесённое со стороны, а не «мелочь»."""
    before = integrity.collect(medium)
    with open(f"{medium['esp']}/EFI/BOOT/evil.efi", "wb") as handle:
        handle.write(b"payload")

    difference = integrity.compare(before, integrity.collect(medium))
    assert difference["added"] == ["esp:EFI/BOOT/evil.efi"]


def test_the_esp_is_not_counted_twice(medium):
    """ESP монтируется внутрь /boot, и опись не должна их складывать.

    Иначе одна правка ESP выглядела бы двумя изменениями -- как
    `esp:EFI/...` и как `boot:efi/EFI/...`, -- и число расхождений перестало
    бы значить что-либо.
    """
    manifest = integrity.collect(medium)

    esp_entries = [path for path in manifest if path.startswith("esp:")]
    doubled = [path for path in manifest if path.startswith("boot:efi/")]

    assert esp_entries, "ESP не попал в опись вовсе"
    assert not doubled, "файлы ESP посчитаны и как часть /boot"


def test_the_manifest_cannot_be_forged_without_the_container(medium):
    """Подпись выводится из секрета администратора, а он на носитель не едет.

    Без этого опись можно было бы переписать вместе с загрузчиком: тот, кто
    поменял initramfs, поменял бы и список сумм.
    """
    manifest = integrity.collect(medium)
    secret = b"admin-secret-32-bytes-long------"
    signature = integrity.sign(manifest, secret)

    assert integrity.verify(manifest, signature, secret)
    assert not integrity.verify(manifest, signature, b"someone-elses-secret-32-bytes--")

    tampered = dict(manifest)
    tampered["boot:initramfs-6.12.img"] = "0" * 64
    assert not integrity.verify(tampered, signature, secret)


def test_the_signature_does_not_depend_on_dictionary_order(medium):
    """Подписывается каноническая форма, а не то, как словарь лёг в память."""
    manifest = integrity.collect(medium)
    reversed_order = dict(reversed(list(manifest.items())))
    secret = b"admin-secret-32-bytes-long------"

    assert integrity.sign(manifest, secret) == integrity.sign(reversed_order, secret)


def test_a_missing_area_is_not_an_error(tmp_path):
    """Каталога может не быть -- например, в сухом прогоне.

    Падать здесь нельзя: опись снимается в конце записи, и исключение на
    последнем шаге испортило бы носитель, который уже готов.
    """
    assert integrity.collect({"boot": str(tmp_path / "нет"), "esp": ""}) == {}


def test_slot_files_and_the_slot_choice_are_not_in_the_manifest(tmp_path):
    """Э4/Э9: обновление законно меняет каталоги слотов и переменные GRUB --
    в опись они не входят (слот сверяется с подписанным выпуском, Э5)."""
    from portable_os_admin.install import integrity

    boot, esp = tmp_path / "boot", tmp_path / "boot" / "efi"
    for path in (boot / "slot-a" / "vmlinuz", boot / "slot-b" / "initrd.img", boot / "poa-medium.img",
                 boot / "grub" / "grub.cfg", esp / "EFI" / "poa" / "grubenv", esp / "EFI" / "BOOT" / "BOOTX64.EFI"):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"x")
    manifest = integrity.collect({"boot": str(boot), "esp": str(esp)})
    assert set(manifest) == {"boot:poa-medium.img", "boot:grub/grub.cfg", "esp:EFI/BOOT/BOOTX64.EFI"}


def test_an_old_manifest_with_slot_files_does_not_report_them_missing():
    """Носитель записан до Э5: слоты и grubenv в его описи есть, но их законно
    меняет обновление -- «пропало» о них было бы ложной тревогой."""
    from portable_os_admin.install import integrity as module

    expected = {"boot:slot-a/vmlinuz": "1", "esp:EFI/poa/grubenv": "2", "esp:EFI/BOOT/BOOTX64.EFI": "3"}
    actual = {"esp:EFI/BOOT/BOOTX64.EFI": "3"}
    assert module.is_intact(module.compare(expected, actual))
    assert module.compare(expected, {})["removed"] == ["esp:EFI/BOOT/BOOTX64.EFI"]


def test_only_the_exact_redos_boot_success_transition_is_allowed(tmp_path):
    from portable_os_admin.install import grubenv, integrity

    env = tmp_path / "grub2/grubenv"
    env.parent.mkdir()
    env.write_bytes(grubenv.render({}))
    roots = {"boot": str(tmp_path)}
    before = integrity.collect(roots)
    env.write_bytes(grubenv.render({"boot_success": "1"}))
    after = integrity.collect(roots)
    assert integrity.is_intact(integrity.compare(before, after))
    assert not integrity.is_intact(integrity.compare(after, before))
    for content in [grubenv.render({"boot_success": "1", "extra": "x"}),
                    grubenv.render({"boot_success": "0"}), env.read_bytes()[:-1]+b"!"]:
        env.write_bytes(content)
        assert integrity.compare(before, integrity.collect(roots))["changed"] == ["boot:grub2/grubenv"]
    assert integrity.compare({"boot:kernel": next(iter(before.values()))},
                             {"boot:kernel": next(iter(after.values()))})["changed"] == ["boot:kernel"]


def test_efi_is_compared_to_the_source_including_generated_fallback_and_menu(tmp_path):
    import shutil
    from portable_os_admin.errors import InstallError
    from portable_os_admin.install import integrity

    source, written = tmp_path/"source", tmp_path/"written"
    vendor = source/"boot/efi/EFI/redos"
    vendor.mkdir(parents=True)
    for name in ("shimx64.efi", "grubx64.efi", "mmx64.efi"):
        (vendor/name).write_bytes(name.encode())
    shutil.copytree(source, written)
    tree = written/"boot/efi/EFI"
    fallback = tree/"BOOT"
    shutil.copytree(vendor, fallback)
    (fallback/"shimx64.efi").rename(fallback/"BOOTX64.EFI")
    (tree/"redos/grub.cfg").write_text("menu")
    integrity.verify_efi(source, written, "menu")
    for path in (fallback/"BOOTX64.EFI", tree/"redos/grub.cfg", tree/"redos/grubx64.efi"):
        original = path.read_bytes()
        path.write_bytes(b"damage")
        with pytest.raises(InstallError):
            integrity.verify_efi(source, written, "menu")
        path.write_bytes(original)
    (fallback/"more.efi").write_bytes(b"unexpected")
    with pytest.raises(InstallError):
        integrity.verify_efi(source, written, "menu")
