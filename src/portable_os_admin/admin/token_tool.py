"""Локальное обслуживание аппаратных ключей на доверенной станции."""
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .. import rutoken as rt


def inventory(flash):
    with rt.Token() as token:
        matches = [(s, info) for _, s, info in token.devices() if bool(info.flags & 128) == flash]
    if len(matches) != 1:
        raise rt.TokenError("Подключите один Рутокен выбранного типа.")
    return matches[0]


def operate(action, serial, flash, current, new="", repeat="", public=None):
    if not current:
        raise rt.TokenError("Введите действующий PIN.")
    if action in ("change-so", "change-pin", "reset-pin"):
        if (new != repeat or len(new) < 8 or not new.isascii() or not new.isalnum()
                or new in (current, "12345678", "87654321")):
            raise rt.TokenError("Нужен новый PIN из 8 или более латинских букв или цифр. Проверьте повтор.")
    if action in ("unblock", "reset-pin"):
        rt.reset_pin(serial, flash, current, new, unblock_only=action == "unblock")
        return
    with rt.Token() as token:
        info = token.select(serial, flash)
        if action in ("change-so", "change-pin"):
            so = action == "change-so"
            minimum = info.ulMinAdminPinLen if so else info.ulMinUserPinLen
            maximum = info.ulMaxAdminPinLen if so else info.ulMaxUserPinLen
            if not minimum <= len(new) <= maximum:
                raise rt.TokenError("Длина PIN не соответствует политике устройства.")
            if not so and not info.flags & 2:
                raise rt.TokenError("Политика устройства запрещает самостоятельную смену PIN.")
            token.login(current, so=so, write=True)
            token.call("C_SetPIN", token.session, current.encode(), rt.ULONG(len(current.encode())),
                       new.encode(), rt.ULONG(len(new)))
            return
        if action not in ("provision", "export"):
            raise rt.TokenError("Недопустимая операция.")
        rt.require_personal_pins(info)
        if public and Path(public).exists():
            raise rt.TokenError("Выберите новое имя файла.")
        token.login(current, write=action == "provision")
        modulus = (token.initialize_key() if action == "provision"
                   else token.key(rt.FLASH if flash else rt.ADMIN)[1])
        key = rsa.RSAPublicNumbers(65537, int.from_bytes(modulus, "big")).public_key()
        if public:
            with Path(public).open("xb") as f:
                f.write(key.public_bytes(serialization.Encoding.PEM,
                                         serialization.PublicFormat.SubjectPublicKeyInfo))
