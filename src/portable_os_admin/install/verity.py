"""Создание дерева dm-verity через системную библиотеку РЕД ОС."""
from __future__ import annotations

import ctypes
import os
import stat
import tempfile
from pathlib import Path

from ..errors import InstallError

BLOCK_SIZE = 4096
MAX_DATA_BLOCKS = 9_999_999_999  # предел десятичных блоков в ранней загрузке
_DIGEST_SIZE = 32
_CRYPT_VERITY_CREATE_HASH = 1 << 2
_CRYPT_ANY_SLOT = -1


class _VerityParams(ctypes.Structure):
    # Публичный struct crypt_params_verity из lib/libcryptsetup.h, ABI .so.12.
    # https://www.kernel.org/pub/linux/utils/cryptsetup/v2.4/cryptsetup-2.4.1.tar.xz
    _fields_ = [
        ("hash_name", ctypes.c_char_p),
        ("data_device", ctypes.c_char_p),
        ("hash_device", ctypes.c_char_p),
        ("fec_device", ctypes.c_char_p),
        ("salt", ctypes.c_char_p),
        ("salt_size", ctypes.c_uint32),
        ("hash_type", ctypes.c_uint32),
        ("data_block_size", ctypes.c_uint32),
        ("hash_block_size", ctypes.c_uint32),
        ("data_size", ctypes.c_uint64),
        ("hash_area_offset", ctypes.c_uint64),
        ("fec_area_offset", ctypes.c_uint64),
        ("fec_roots", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
    ]


def _load_cryptsetup() -> ctypes.CDLL:
    try:
        library = ctypes.CDLL("libcryptsetup.so.12")
        library.crypt_init.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_char_p]
        library.crypt_init.restype = ctypes.c_int
        library.crypt_format.argtypes = [
            ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(_VerityParams),
        ]
        library.crypt_format.restype = ctypes.c_int
        library.crypt_volume_key_get.argtypes = [
            ctypes.c_void_p, ctypes.c_int, ctypes.POINTER(ctypes.c_char),
            ctypes.POINTER(ctypes.c_size_t), ctypes.c_char_p, ctypes.c_size_t,
        ]
        library.crypt_volume_key_get.restype = ctypes.c_int
        library.crypt_free.argtypes = [ctypes.c_void_p]
        library.crypt_free.restype = None
    except (OSError, AttributeError) as exc:
        raise InstallError("Для сборки dm-verity нужна системная библиотека libcryptsetup.so.12") from exc
    return library


def _regular_file(path: Path) -> os.stat_result:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise InstallError(f"dm-verity ожидает обычный файл: {path}")
    return info


def data_blocks(archive: str | os.PathLike) -> int:
    """Число блоков образа, проверяемых dm-verity."""
    try:
        size = _regular_file(Path(archive)).st_size
    except OSError as exc:
        raise InstallError(f"Не прочитать размер образа dm-verity: {exc}") from exc
    blocks, remainder = divmod(size, BLOCK_SIZE)
    if remainder or not 1 <= blocks <= MAX_DATA_BLOCKS:
        raise InstallError(
            f"Размер образа dm-verity должен быть кратен {BLOCK_SIZE}, "
            f"нужно от 1 до {MAX_DATA_BLOCKS} блоков"
        )
    return blocks


def _check_result(result: int, operation: str) -> None:
    if result < 0:
        raise InstallError(f"dm-verity: {operation}: {os.strerror(-result)}")


def format_image(archive: str | os.PathLike, tree: str | os.PathLike) -> tuple[str, str]:
    """Записать дерево с обычным заголовком и вернуть корневой хеш и соль."""
    archive = Path(archive)
    tree = Path(tree)
    blocks = data_blocks(archive)
    salt = os.urandom(_DIGEST_SIZE)
    params = _VerityParams(
        hash_name=b"sha256",
        data_device=os.fsencode(archive),
        salt=salt,
        salt_size=len(salt),
        hash_type=1,
        data_block_size=BLOCK_SIZE,
        hash_block_size=BLOCK_SIZE,
        data_size=blocks,
        flags=_CRYPT_VERITY_CREATE_HASH,
    )
    root_hash = ctypes.create_string_buffer(_DIGEST_SIZE)
    root_hash_size = ctypes.c_size_t(len(root_hash))
    try:
        try:
            previous_tree = _regular_file(tree)
        except FileNotFoundError:
            previous_tree = None
        if previous_tree is not None and os.path.samestat(archive.lstat(), previous_tree):
            raise InstallError("Образ и дерево dm-verity должны быть разными файлами")

        library = _load_cryptsetup()
        # Библиотеке нужен существующий файл. Ошибка форматирования не должна
        # оставлять недописанное дерево на месте готового выпуска.
        with tempfile.TemporaryDirectory(prefix=".verity-", dir=tree.parent) as staging:
            staged = Path(staging) / "tree"
            staged.touch(mode=0o600)
            device = ctypes.c_void_p()
            try:
                _check_result(library.crypt_init(ctypes.byref(device), os.fsencode(staged)),
                              "открытие файла дерева")
                _check_result(library.crypt_format(device, b"VERITY", None, None, None, None,
                                                   0, ctypes.byref(params)), "форматирование дерева")
                _check_result(library.crypt_volume_key_get(device, _CRYPT_ANY_SLOT, root_hash,
                                                           ctypes.byref(root_hash_size), None, 0),
                              "получение корневого хеша")
            finally:
                library.crypt_free(device)
            if root_hash_size.value != _DIGEST_SIZE:
                raise InstallError("dm-verity: библиотека вернула неверный размер корневого хеша")
            staged.replace(tree)
    except OSError as exc:
        raise InstallError(f"Не записать дерево dm-verity: {exc}") from exc
    return root_hash.raw.hex(), salt.hex()
