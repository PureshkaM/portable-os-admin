"""Рутокен ЭЦП через PKCS#11. Используется также в initramfs РЕД ОС."""
from __future__ import annotations

import ctypes as C
import hashlib
import os
import re
import sys
import threading

# Только штатные пути установки. Динамическая библиотека исполняется с правами процесса.
MODULES = ("/usr/lib64/librtpkcs11ecp.so", "/usr/lib/librtpkcs11ecp.so",
           "/usr/lib/aarch64-linux-gnu/librtpkcs11ecp.so", "/usr/lib/x86_64-linux-gnu/librtpkcs11ecp.so",
           "/opt/aktivco/lib/librtpkcs11ecp.so")
FLASH = "workplace-disk-v1"
ADMIN = "workplace-admin-v1"
_LOCK = threading.RLock()
ULONG = C.c_ulong
BBOOL = C.c_ubyte

class TokenError(ValueError):
    pass


class Version(C.Structure):
    _fields_ = [("major", C.c_ubyte), ("minor", C.c_ubyte)]


class TokenInfo(C.Structure):
    _fields_ = [("label", C.c_char * 32), ("manufacturerID", C.c_char * 32), ("model", C.c_char * 16),
                ("serialNumber", C.c_char * 16), ("flags", ULONG), ("ulMaxSessionCount", ULONG),
                ("ulSessionCount", ULONG), ("ulMaxRwSessionCount", ULONG), ("ulRwSessionCount", ULONG),
                ("ulMaxPinLen", ULONG), ("ulMinPinLen", ULONG), ("ulTotalPublicMemory", ULONG),
                ("ulFreePublicMemory", ULONG), ("ulTotalPrivateMemory", ULONG),
                ("ulFreePrivateMemory", ULONG), ("hardwareVersion", Version),
                ("firmwareVersion", Version), ("utcTime", C.c_char * 16)]


class TokenInfoExtended(C.Structure):   # rtpkcs11t.h, CK_TOKEN_INFO_EXTENDED
    _fields_ = [("ulSizeofThisStructure", ULONG), ("ulTokenType", ULONG), ("ulProtocolNumber", ULONG),
                ("ulMicrocodeNumber", ULONG), ("ulOrderNumber", ULONG), ("flags", ULONG),
                ("ulMaxAdminPinLen", ULONG), ("ulMinAdminPinLen", ULONG), ("ulMaxUserPinLen", ULONG),
                ("ulMinUserPinLen", ULONG), ("ulMaxAdminRetryCount", ULONG),
                ("ulAdminRetryCountLeft", ULONG), ("ulMaxUserRetryCount", ULONG),
                ("ulUserRetryCountLeft", ULONG), ("serialNumber", C.c_ubyte * 8),
                ("ulTotalMemory", ULONG), ("ulFreeMemory", ULONG), ("ATR", C.c_ubyte * 64),
                ("ulATRLen", ULONG), ("ulTokenClass", ULONG), ("ulBatteryVoltage", ULONG),
                ("ulBodyColor", ULONG), ("ulFirmwareChecksum", ULONG),
                ("ulBatteryPercentage", ULONG), ("ulBatteryFlags", ULONG)]


class Attribute(C.Structure):
    _fields_ = [("type", ULONG), ("pValue", C.c_void_p), ("ulValueLen", ULONG)]


class Mechanism(C.Structure):
    _fields_ = [("mechanism", ULONG), ("pParameter", C.c_void_p), ("ulParameterLen", ULONG)]



def serial_number(value):
    normalized = value.lower().strip()
    if not re.fullmatch(r"(?:0{8})?[0-9a-f]{8}", normalized) or int(normalized, 16) == 0:
        raise TokenError("Не удалось определить серийный номер Рутокена.")
    return normalized[-8:]


def module_path():
    for path in MODULES:
        if os.path.isfile(path):
            path = os.path.realpath(path)
            check = path
            while check != "/":
                info = os.stat(check)
                if info.st_uid or info.st_mode & 0o022:
                    raise TokenError("Проверьте владельца и права библиотеки Рутокена.")
                check = os.path.dirname(check)
            return path
    raise TokenError("Установите библиотеку Рутокен ЭЦП и службу pcscd.")


class Token:
    def __init__(self):
        self._keep = []
        self.session = ULONG(0)
        self.lib = None

    _library = None
    _sessions = 0

    def __enter__(self):
        with _LOCK:
            if not Token._sessions:
                try:
                    self.lib = C.CDLL(module_path())
                    self.call("C_Initialize", None)
                except OSError as exc:
                    raise TokenError("Не удалось загрузить библиотеку Рутокена.") from exc
                Token._library = self.lib
            else:
                self.lib = Token._library
            Token._sessions += 1
            self.logged = False
            return self

    def close(self):
        with _LOCK:
            if self.lib is None:
                return
            if self.session.value:
                if self.logged:
                    self.lib.C_Logout(self.session)
                self.lib.C_CloseSession(self.session)
                self.session = ULONG(0)
            Token._sessions -= 1
            if not Token._sessions:
                self.lib.C_Finalize(None)
                Token._library = None
            self.lib = None

    def __exit__(self, *_):
        self.close()

    def call(self, name, *args):
        with _LOCK:
            if self.lib is None:
                raise TokenError("Сеанс Рутокена закрыт.")
            rv = getattr(self.lib, name)(*args)
        if rv:
            why = {0xa0:"Неверный PIN. Повтор автоматически не выполняется.",
                   0xa4:"PIN заблокирован.", 0xe0:"Токен отключён.",
                   0x100:"На токене уже открыт сеанс."}
            raise TokenError(why.get(rv, f"Рутокен: {name}, ошибка 0x{rv:x}."))

    def devices(self):
        slots = (ULONG * 32)()
        count = ULONG(32)
        self.call("C_GetSlotList", BBOOL(1), slots, C.byref(count))
        for slot in slots[:count.value]:
            info = TokenInfo()
            self.call("C_GetTokenInfo", ULONG(slot), C.byref(info))
            if b"rutoken ecp" not in info.model.lower():
                continue
            ext = TokenInfoExtended()
            ext.ulSizeofThisStructure = C.sizeof(ext)
            self.call("C_EX_GetTokenInfoExtended", ULONG(slot), C.byref(ext))
            yield ULONG(slot), serial_number(info.serialNumber.decode("ascii")), ext

    def select(self, serial, flash):
        serial = serial_number(serial)
        found = [(slot, ext) for slot, sn, ext in self.devices() if sn == serial]
        if len(found) != 1 or bool(found[0][1].flags & 128) != flash:
            raise TokenError("Нет единственного токена нужного типа с указанным номером.")
        self.slot, self.info = found[0]
        self.serial = serial
        self.flash = flash
        return self.info

    def login(self, pin, *, so=False, write=False):
        self.call("C_OpenSession", self.slot, ULONG(6 if write or so else 4), None, None, C.byref(self.session))
        info = TokenInfo()
        self.call("C_GetTokenInfo", self.slot, C.byref(info))
        if serial_number(info.serialNumber.decode("ascii")) != self.serial:
            raise TokenError("Перед входом устройство изменилось.")
        # Обновляем счётчики прямо перед входом, не полагаясь на состояние при открытии окна.
        fresh = TokenInfoExtended()
        fresh.ulSizeofThisStructure = C.sizeof(fresh)
        self.call("C_EX_GetTokenInfoExtended", self.slot, C.byref(fresh))
        if fresh.flags != self.info.flags:
            raise TokenError("Состояние Рутокена изменилось. Повторите проверку устройства.")
        attempts = fresh.ulAdminRetryCountLeft if so else fresh.ulUserRetryCountLeft
        if attempts < 2:
            raise TokenError("Осталась одна попытка или PIN заблокирован. Вход остановлен.")
        secret = pin.encode() if isinstance(pin, str) else pin
        if secret == (b"87654321" if so else b"12345678"):
            if (fresh.flags & (4 if so else 8)
                    or fresh.ulUserRetryCountLeft != fresh.ulMaxUserRetryCount
                    or fresh.ulAdminRetryCountLeft != fresh.ulMaxAdminRetryCount):
                raise TokenError("Заводской PIN при таком состоянии устройства использовать нельзя.")
        role = "Admin" if so else "User"
        if not getattr(self.info,"ulMin"+role+"PinLen") <= len(secret) <= getattr(self.info,"ulMax"+role+"PinLen"):
            raise TokenError("Недопустимая длина PIN.")
        self.call("C_Login", self.session, ULONG(0 if so else 1), secret, ULONG(len(secret)))
        self.logged = True

    def template(self, pairs) -> "tuple[Attribute * int, int]":
        arr = (Attribute * len(pairs))()
        for i, (kind, value) in enumerate(pairs):
            if isinstance(value, bool):
                buf = (BBOOL * 1)(int(value))
            elif isinstance(value, int):
                buf = (ULONG * 1)(value)
            else:
                buf = C.create_string_buffer(bytes(value), len(value))
            self._keep.append(buf)
            arr[i].type, arr[i].pValue, arr[i].ulValueLen = kind, C.cast(buf, C.c_void_p), C.sizeof(buf)
        return arr, len(pairs)

    def find(self, pairs) -> "list[int]":
        self._keep.clear()
        tpl, n = self.template(pairs)
        self.call("C_FindObjectsInit", self.session, tpl, ULONG(n))
        out, handles, got = [], (ULONG * 32)(), ULONG(0)
        try:
            while True:
                self.call("C_FindObjects", self.session, handles, ULONG(32), C.byref(got))
                if not got.value:
                    return out
                out.extend(handles[: got.value])
        finally:
            self.call("C_FindObjectsFinal",self.session)

    def attr(self, handle: int, kind: int) -> bytes:
        a = Attribute(kind, None, 0)
        self.call("C_GetAttributeValue", self.session, ULONG(handle), C.byref(a), ULONG(1))
        if a.ulValueLen in (0, ULONG(-1).value):
            return b""
        if a.ulValueLen > 4096:
            raise TokenError("Некорректный атрибут ключа.")
        buf = C.create_string_buffer(a.ulValueLen)
        a.pValue = C.cast(buf, C.c_void_p)
        self.call("C_GetAttributeValue", self.session, ULONG(handle), C.byref(a), ULONG(1))
        return buf.raw[: a.ulValueLen]

    def generate_pair(self, mech: int, public, private) -> "tuple[int, int]":
        m = Mechanism(mech, None, 0)
        pub_t, pub_n = self.template(public)
        prv_t, prv_n = self.template(private)
        pub, prv = ULONG(0), ULONG(0)
        self.call("C_GenerateKeyPair", self.session, C.byref(m), pub_t, ULONG(pub_n),
                  prv_t, ULONG(prv_n), C.byref(pub), C.byref(prv))
        return pub.value, prv.value

    def sign(self, key: int, mech: int, data: bytes) -> bytes:
        m = Mechanism(mech, None, 0)
        self.call("C_SignInit", self.session, C.byref(m), ULONG(key))
        size = ULONG(0)
        self.call("C_Sign", self.session, data, ULONG(len(data)), None, C.byref(size))
        out = C.create_string_buffer(size.value)
        self.call("C_Sign", self.session, data, ULONG(len(data)), out, C.byref(size))
        return out.raw[: size.value]


    def handles(self, label, kind):
        return self.find([(0,kind), (1,True), (3,label.encode()), (0x102,label.encode()), (0x100,0)])

    def generate(self, label):
        if self.handles(label,2) or self.handles(label,3):
            raise TokenError("Ключ с таким назначением уже есть. Перезапись запрещена.")
        common = [(1,True),(3,label.encode()),(0x102,label.encode()),(0x100,0)]
        return self.generate_pair(0, common+[(0,2),(2,False),(0x10a,True),(0x121,2048),(0x122,b"\x01\x00\x01")],
                                  common+[(0,3),(2,True),(0x103,True),(0x162,False),(0x108,True)])

    def key(self, label):
        pub, prv = self.handles(label,2), self.handles(label,3)
        if len(pub)!=1 or len(prv)!=1:
            raise TokenError("Не найдена единственная пара ключей. Подготовьте Рутокен.")
        for kind,expected in [(2,1),(0x103,1),(0x162,0),(0x163,1),(0x164,1),(0x165,1),(0x108,1)]:
            if self.attr(prv[0],kind)!=bytes([expected]):
                raise TokenError("Не подтверждена аппаратная защита ключа.")
        modulus = self.attr(pub[0],0x120)
        if len(modulus)!=256 or int.from_bytes(self.attr(pub[0],0x122),"big")!=65537:
            raise TokenError("Параметры ключа Рутокена не поддерживаются.")
        return prv[0], modulus

    def sign_sha256(self, handle, data):
        signature = self.sign(handle,0x40,data)
        if len(signature)!=256:
            raise TokenError("Не удалось проверить размер подписи Рутокена.")
        return signature

    def authenticated(self):
        # CK_SESSION_INFO = slotID, state, flags, ulDeviceError.
        status = (ULONG * 4)()
        try:
            self.call("C_GetSessionInfo", self.session, C.byref(status))
            return status[0] == self.slot.value and status[1] in (1, 3) and not status[3]
        except TokenError:
            return False

    def initialize_key(self):
        label = FLASH if self.flash else ADMIN
        self.generate(label)
        return self.key(label)[1]

    def unlock(self, media, nonce):
        if not self.flash or not re.fullmatch("[0-9a-f]{8}-[0-9a-f]{8}", media):
            raise TokenError("Неверная привязка ключа.")
        if not re.fullmatch("[0-9a-f]{64}", nonce):
            raise TokenError("Неверная соль носителя.")
        handle, _ = self.key(FLASH)
        context = f"workplace-luks-v1/{self.serial}/{media}/{nonce}".encode("ascii")
        return hashlib.sha256(self.sign_sha256(handle, context)).hexdigest().encode("ascii")


def require_personal_pins(info):
    if info.flags & 12 != 12:
        raise TokenError("Перед выдачей смените заводские PIN пользователя и администратора.")
    if not info.flags & 1:
        raise TokenError("Политика токена не допускает восстановление PIN администратором.")


def open_token(serial, pin, flash):
    token = Token().__enter__()
    try:
        require_personal_pins(token.select(serial, flash))
        token.login(pin)
        return token
    except BaseException:
        token.close()
        raise


def unlock_volume(serial, media, nonce, pin):
    token = open_token(serial, pin, True)
    try:
        return token.unlock(media, nonce)
    finally:
        token.close()


def reset_pin(serial, flash, admin_pin, new_pin, *, unblock_only=False):
    """Только явный вход SO на доверенном ПК. Не форматирует память и не снимает отзыв."""
    with Token() as token:
        info = token.select(serial, flash)
        if not info.flags & 4:
            raise TokenError("Сначала замените заводской PIN администратора штатным средством.")
        if not unblock_only:
            secret = new_pin.encode()
            if not info.flags & 1 or not max(8, info.ulMinUserPinLen) <= len(secret) <= info.ulMaxUserPinLen:
                raise TokenError("Проверьте политику смены PIN и допустимую длину.")
            if new_pin == admin_pin or new_pin == "12345678":
                raise TokenError("Нужен новый личный PIN.")
        token.login(admin_pin, so=True)
        if unblock_only:
            token.call("C_EX_UnblockUserPIN", token.session)
        else:
            token.call("C_InitPIN", token.session, secret, ULONG(len(secret)))


def boot():
    # Только stdin и stdout. В режиме ранней загрузки парольного обхода нет.
    if sys.argv[1:] == ["--dependencies"]:
        # Ровно модули, загруженные в изолированном интерпретаторе РЕД ОС.
        import encodings.ascii
        import encodings.utf_8
        print("\n".join(sorted({module.__file__ for module in sys.modules.copy().values()
                                  if getattr(module, "__file__", "").startswith("/usr/")})))
        return 0
    if sys.argv[1:] == ["--check"]:
        C.CDLL(module_path())
        return 0
    if len(sys.argv) != 4:
        return 2
    try:
        pin = sys.stdin.buffer.read(251).rstrip(b"\n")
        key = unlock_volume(*sys.argv[1:], pin)
        sys.stdout.buffer.write(key)
        return 0
    except (TokenError, OSError, AttributeError):
        return 1


if __name__ == "__main__":
    sys.exit(boot())
