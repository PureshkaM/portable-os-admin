"""Поведение профилей носителя."""
from __future__ import annotations

from portable_os_admin.install import medium
from portable_os_admin.install.backends.constants import SERVICE_KEY_PATH


def test_the_flash_profile_says_the_key_can_leave_with_a_copy():
    """У флешки ключ тома выводится из парольной фразы -- значит снятая копия
    образа открывается там же, где известна фраза. Это названная в README
    граница модели угроз, и она должна быть названа и в коде."""
    assert medium.FLASH.key_leaves_the_medium is True


def test_the_flash_profile_does_not_claim_to_prevent_boot_tampering():
    """Опись обнаруживает подмену загрузчика после факта: initramfs успевает
    получить фразу. Обещать запрет там, где есть только обнаружение, -- это
    ровно тот вид лжи, ради которого модуль и написан."""
    assert medium.FLASH.boot_tampering_is_prevented is False
    assert medium.FLASH.boot_protection is medium.BootProtection.SIGNED_MANIFEST


def test_the_flash_profile_knows_where_its_service_key_lies():
    """Файл ключа служебных томов -- свойство носителя, а не установщика: у
    токена его не будет вовсе."""
    assert medium.FLASH.service_key_path == SERVICE_KEY_PATH


def test_only_explicit_profiles_are_accepted():
    import pytest
    assert medium.profile("") is medium.FLASH
    assert medium.profile("flash") is medium.FLASH
    with pytest.raises(ValueError):
        medium.profile("token")
    assert set(medium.PROFILES) == {"flash","rutoken"}


def test_description_reads_as_a_sentence_about_the_real_thing():
    line = medium.FLASH.describe()
    assert "парольной фразы" in line
    assert "не запрещается" in line


def test_the_flash_proves_itself_with_a_file_key_and_is_guarded_by_the_ratchet():
    """Ключ флешки копируется вместе с хранилищем -- поэтому копию ловит звено
    последовательности на сервере, а TOTP нужен всегда (LIVE-2.0)."""
    assert medium.FLASH.device_key is medium.DeviceKey.FILE
    assert medium.FLASH.signature_alg == "ed25519"
    assert medium.FLASH.clone_protection is medium.CloneProtection.RATCHET
    assert medium.FLASH.totp_by_default is True


def test_rutoken_uses_the_chip_for_unlock_and_retains_independent_controls():
    token = medium.profile("rutoken")
    assert token.volume_key is medium.VolumeKey.TOKEN_DERIVED
    assert token.key_leaves_the_medium and not token.boot_tampering_is_prevented
    assert token.identification is medium.Identification.DEVICE_IDENTITY
    assert token.service_key_path == SERVICE_KEY_PATH
    assert token.device_key is medium.DeviceKey.FILE
    assert token.signature_alg == "ed25519"
    assert token.clone_protection is medium.CloneProtection.RATCHET and token.totp_by_default
    assert "PIN" in token.describe()
