"""Administrator-side recovery flow (UC-7 "Выдача кода восстановления доступа").

The counterpart that runs on the portable medium itself is the reference
shell script in recovery/recovery_module.sh (see README, раздел «Архитектура» for how
the two sides fit together).
"""
from __future__ import annotations

from .. import crypto
from ..container import AdminContainer, RecoveryRecord
from ..errors import MediaNotRegisteredError, RecoveryDeniedError
from ..session import AdminSession
from .request import RecoveryRequest, KIND_MACHINES


def protect_answer(request, code):
    """Одноразовый X25519. Целостность расшифрованного кода проверяет слот LUKS."""
    import base64
    import hashlib
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import x25519
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    key = x25519.X25519PrivateKey.generate()
    try:
        recipient = serialization.load_der_public_key(base64.b64decode(request.ephemeral))
        if not isinstance(recipient, x25519.X25519PublicKey):
            raise ValueError
        shared = key.exchange(recipient)
    except ValueError:
        raise RecoveryDeniedError("Не удалось проверить открытый ключ запроса.") from None
    digest = hashlib.sha256(shared + request.encode().encode("ascii")).digest()
    encryptor = Cipher(algorithms.AES(digest), modes.CTR(bytes(16))).encryptor()
    sealed = encryptor.update(code.encode("ascii")) + encryptor.finalize()
    public = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return base64.b64encode(public).decode() + "." + base64.b64encode(sealed).decode()


class RecoveryService:
    def __init__(self, session: AdminSession):
        self.session = session

    @property
    def container(self) -> AdminContainer:
        return self.session.container

    def issue_code(self, request_text: str) -> str:
        """Implements the normal + exception flows of UC-7:

        - request_text fails to parse/checksum -> RecoveryRequestInvalidError
          (raised by RecoveryRequest.parse before we ever touch the container)
        - no matching media record -> MediaNotRegisteredError
          ("1.0.И.2 Сведения о переносной системе не найдены")
        - no matching / already-used recovery record -> RecoveryDeniedError
          ("1.0.И.3 Recovery-запись недоступна или уже использована")

        On success the record is immediately marked "used"
        ("Восстановление.Код.Фиксация") and the code is returned for the
        administrator to relay to the user."""
        self.session.require_open()
        request = RecoveryRequest.parse(request_text)

        media = self.container.find_media(request.media_id)
        if media is None:
            raise MediaNotRegisteredError(
                f"сведения о переносной системе не найдены (media_id={request.media_id})"
            )

        if media.token_serial and request.kind != KIND_MACHINES:
            raise RecoveryDeniedError("PIN Рутокена восстанавливается на доверенной станции с самим устройством.")
        if media.is_revoked:
            raise RecoveryDeniedError("Носитель отозван. Выдача кода восстановления запрещена.")
        if media.target_os != "redos":
            raise RecoveryDeniedError("Восстановление доступно только для переносных систем на базе РЕД ОС.")

        # Дальше -- полный ID из найденной записи, а не тот, что приехал в
        # запросе: код восстановления выводится из «секрет ‖ media_id ‖ слот»,
        # и при выдаче носителя это был полный ID вместе с приставкой. Возьми
        # мы укороченный -- код не совпал бы с записанным в keyslot.
        record = self.container.find_recovery(media.media_id, request.slot)
        if record is None or record.status != "available":
            raise RecoveryDeniedError("recovery-запись недоступна или уже использована")

        answer = record.code or crypto.derive_recovery_code(self.container.admin_secret, media.media_id, request.slot)
        if media.device_public_key_b64 or request.ephemeral:
            import hashlib
            from ..admin.access_actions import client
            if not request.ephemeral or not media.employee_id:
                raise RecoveryDeniedError("Нужны подтверждённая выдача и открытый запрос новой версии.")
            answer = protect_answer(request, answer)
            self.container.record_event("recovery_checked", media.media_id)
            client(self.container).command("recovery", media=media.media_id, slot=request.slot,
                request_hash=hashlib.sha256(request_text.encode()).hexdigest())
            self.container.record_event("recovery_issued", media.media_id)
        record.status = "used"
        from datetime import datetime, timezone

        record.used_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

        return answer

    def register_recovery_record(self, record: RecoveryRecord) -> None:
        """Used by the installer right after a successful install
        ("Установка.Восстановление.Данные" / "Установка.Контейнер.Сохранение")."""
        self.session.require_open()
        self.container.add_recovery_record(record)
