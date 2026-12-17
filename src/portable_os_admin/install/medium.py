"""Профили USB и Рутокен Flash. Права контроллера не предполагаются по USB-модели."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Protocol

from .backends.constants import SERVICE_KEY_PATH


class VolumeKey(Enum):
    """Чем открывается системный том носителя."""

    #: Парольная фраза пользователя; служебные тома -- файлом ключа на корне.
    PASSPHRASE = "passphrase"
    TOKEN_DERIVED = "token-derived"
    #: Ключ вырабатывается внутри устройства и наружу не выходит.
    DEVICE_CHIP = "device-chip"


class BootProtection(Enum):
    """Чем защищена незашифрованная загрузочная часть."""

    #: Опись путей и хешей, подписанная ключом администратора. Обнаруживает
    #: подмену после факта -- initramfs успевает получить парольную фразу.
    SIGNED_MANIFEST = "signed-manifest"
    #: Раздел, который устройство отдаёт только для чтения; права меняются
    #: аутентификацией в самом устройстве, а не на хосте.
    DEVICE_READ_ONLY = "device-read-only"


class Identification(Enum):
    """Чем носитель опознаётся администратором без парольной фразы."""

    #: `poa/media_id.txt` на ESP плюс UUID томов LUKS.
    BOOT_METADATA = "boot-metadata"
    #: Неперезаписываемый признак самого устройства (серийный номер чипа).
    DEVICE_IDENTITY = "device-identity"


class DeviceKey(Enum):
    """Где живёт ключ, которым носитель подписывает запросы к серверу доступа."""

    #: Файл закрытого ключа в хранилище носителя (под LUKS).
    FILE = "file"
    #: Неизвлекаемый ключ в чипе; подпись делает сам чип через PKCS#11.
    PKCS11 = "pkcs11"


class CloneProtection(Enum):
    """Чем сервер отличает носитель от его копии."""

    #: Сдвигающееся звено: сертификат выдаётся только после того, как носитель
    #: подтвердил запись нового звена; предъявление старого -- клон.
    RATCHET = "ratchet"
    #: Ключ не покидает чипа, копия без устройства подписать ничего не может.
    DEVICE_KEY = "device-key"


class DeviceSigner(Protocol):
    """Подписант носителя: то, что доказывает серверу доступа «это я».

    Граница нарочно узкая -- подпись байтов и открытый ключ. Флешка реализует
    её файлом ключа, токен -- вызовом PKCS#11; остальной клиент сеанса не знает,
    какой у него носитель. Реализации появятся в клиенте сеанса (этап Э8);
    здесь только договор.
    """

    #: Имя алгоритма для поля `alg` протокола v3: "ed25519", позже "p256"
    #: или "gost2012-256". Сервер проверяет подпись тем алгоритмом, который
    #: записан за носителем при регистрации, а не тем, что пришёл в запросе.
    alg: str

    def public_key(self) -> bytes:
        """Открытый ключ в том виде, в каком его регистрирует администратор."""
        ...

    def sign(self, data: bytes) -> bytes:
        """Подпись `data`; для токена -- внутри чипа."""
        ...


@dataclass(frozen=True)
class MediumProfile:
    """Проверяемые свойства конкретного способа выпуска."""

    name: str
    title: str
    volume_key: VolumeKey
    boot_protection: BootProtection
    identification: Identification
    #: Где на носителе лежит файл ключа служебных томов. Пусто, если ключ
    #: живёт в устройстве и файла нет вовсе.
    service_key_path: str = ""
    #: Где ключ носителя для протокола сервера доступа.
    device_key: DeviceKey = DeviceKey.FILE
    #: Алгоритм подписи носителя. Пусто -- ещё не выбран.
    signature_alg: str = "ed25519"
    #: Чем сервер ловит копию носителя.
    clone_protection: CloneProtection = CloneProtection.RATCHET
    #: Требовать ли TOTP по умолчанию (администратор может переопределить).
    totp_by_default: bool = True

    @property
    def key_leaves_the_medium(self) -> bool:
        """Доступен ли секрет открытия тома в памяти компьютера.

        При TOKEN_DERIVED компьютер получает производный секрет для LUKS.
        Закрытый ключ подписи при этом остаётся в чипе.
        """
        return self.volume_key is not VolumeKey.DEVICE_CHIP

    @property
    def boot_tampering_is_prevented(self) -> bool:
        """Запрещена ли подмена загрузчика, а не только замечена."""
        return self.boot_protection is BootProtection.DEVICE_READ_ONLY

    def describe(self) -> str:
        """Одна строка для интерфейса и журналов."""
        if self.boot_tampering_is_prevented:
            boot = "загрузочная часть защищена устройством"
        else:
            boot = "подмена загрузчика обнаруживается описью, но не запрещается"
        if self.volume_key is VolumeKey.TOKEN_DERIVED:
            key = "разблокирование по PIN и ключу чипа"
        elif self.key_leaves_the_medium:
            key = "ключ тома выводится из парольной фразы"
        else:
            key = "ключ тома не покидает устройства"
        return f"{self.title}. {key[0].upper() + key[1:]}. {boot.capitalize()}."


#: Обычная флешка -- то, что программа умеет сегодня.
FLASH = MediumProfile(
    name="flash",
    title="Обычная флешка",
    volume_key=VolumeKey.PASSPHRASE,
    boot_protection=BootProtection.SIGNED_MANIFEST,
    identification=Identification.BOOT_METADATA,
    service_key_path=SERVICE_KEY_PATH,
)

RUTOKEN = MediumProfile(
    name="rutoken", title="Рутокен ЭЦП Flash",
    volume_key=VolumeKey.TOKEN_DERIVED,
    boot_protection=BootProtection.SIGNED_MANIFEST,
    identification=Identification.DEVICE_IDENTITY,
    service_key_path=SERVICE_KEY_PATH,
)

PROFILES = {p.name: p for p in (FLASH, RUTOKEN)}

#: Вид по умолчанию. Отдельным именем, а не `PROFILES["flash"]` по месту:
#: когда видов станет два, выбор появится в одном месте, а не в десяти.
DEFAULT = FLASH


def profile(name: str = "") -> MediumProfile:
    """Не допускаем неявного перехода с аппаратного режима на пароль."""
    if name and name not in PROFILES:
        raise ValueError("Неизвестный вид носителя")
    return PROFILES[name or DEFAULT.name]
