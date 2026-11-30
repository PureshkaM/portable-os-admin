import errno
import hashlib
import shutil
import subprocess

import pytest

from portable_os_admin.errors import InstallError
from portable_os_admin.install import verity


@pytest.mark.parametrize("size", [0, 4097])
def test_verity_rejects_empty_or_unaligned_image(tmp_path, size):
    archive = tmp_path / "rootfs.squashfs"
    archive.write_bytes(b"x" * size)
    tree = tmp_path / "rootfs.verity"
    with pytest.raises(InstallError, match="должен быть кратен"):
        verity.format_image(archive, tree)
    assert not tree.exists()


def test_verity_rejects_nonregular_paths_and_overwriting_image(tmp_path):
    archive = tmp_path / "rootfs.squashfs"
    image = b"x" * verity.BLOCK_SIZE
    archive.write_bytes(image)
    tree = tmp_path / "rootfs.verity"
    tree.symlink_to(archive)
    with pytest.raises(InstallError, match="обычный файл"):
        verity.data_blocks(tree)
    with pytest.raises(InstallError, match="обычный файл"):
        verity.format_image(archive, tree)
    with pytest.raises(InstallError, match="разными файлами"):
        verity.format_image(archive, archive)
    assert tree.is_symlink()
    assert archive.read_bytes() == image


def test_verity_format_failure_keeps_previous_tree(tmp_path, monkeypatch):
    archive = tmp_path / "rootfs.squashfs"
    archive.write_bytes(b"x" * verity.BLOCK_SIZE)
    tree = tmp_path / "rootfs.verity"
    tree.write_bytes(b"previous tree")
    closed = []

    class FailingLibrary:
        def crypt_init(self, *_args):
            return 0

        def crypt_format(self, *_args):
            return -errno.EIO

        def crypt_free(self, *_args):
            closed.append(True)

    monkeypatch.setattr(verity, "_load_cryptsetup", FailingLibrary)
    with pytest.raises(InstallError, match="форматирование дерева"):
        verity.format_image(archive, tree)
    assert closed == [True]
    assert tree.read_bytes() == b"previous tree"
    assert sorted(path.name for path in tmp_path.iterdir()) == [archive.name, tree.name]


@pytest.fixture
def formatted_image(tmp_path):
    try:
        verity._load_cryptsetup()
    except InstallError as exc:
        pytest.skip(str(exc))
    archive = tmp_path / "образ с пробелом.squashfs"
    archive.write_bytes(b"".join(bytes([i]) * verity.BLOCK_SIZE for i in range(130)))
    tree = tmp_path / "rootfs.verity"
    root_hash, salt = verity.format_image(archive, tree)
    return archive, tree, root_hash, salt


def test_system_library_creates_a_verity_v1_tree(formatted_image):
    archive, tree, root_hash, salt = formatted_image
    contents = tree.read_bytes()
    assert verity.data_blocks(archive) == 130
    assert contents[:8] == b"verity\x00\x00"
    assert len(salt) == 64
    # У формата 1 соль добавляется перед верхним блоком дерева, за заголовком.
    top_block = contents[verity.BLOCK_SIZE:2 * verity.BLOCK_SIZE]
    assert root_hash == hashlib.sha256(bytes.fromhex(salt) + top_block).hexdigest()


@pytest.mark.skipif(shutil.which("veritysetup") is None, reason="reference veritysetup unavailable")
def test_veritysetup_verifies_library_output_and_rejects_corruption(formatted_image):
    archive, tree, root_hash, _salt = formatted_image
    command = ["veritysetup", "verify", str(archive), str(tree), root_hash]
    result = subprocess.run(command, capture_output=True, timeout=15)
    assert result.returncode == 0, result.stderr
    with archive.open("r+b") as handle:
        handle.write(b"x")
    result = subprocess.run(command, capture_output=True, timeout=15)
    assert result.returncode != 0
