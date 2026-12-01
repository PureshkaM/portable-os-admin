from .base import InstallBackend
from .redos import RedOSInstallBackend

BACKENDS: dict[str, type[InstallBackend]] = {
    "redos": RedOSInstallBackend,
}


def get_backend(target_os: str) -> InstallBackend:
    if target_os == "debian":
        raise ValueError("Создание переносных систем поддерживается только для РЕД ОС.")
    try:
        return BACKENDS[target_os]()
    except KeyError as exc:
        raise ValueError(f"неизвестный backend установки: {target_os!r}") from exc


__all__ = [
    "InstallBackend",
    "RedOSInstallBackend",
    "BACKENDS",
    "get_backend",
]
