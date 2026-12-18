import hashlib
import importlib.util
from pathlib import Path

import pytest

tool = Path(__file__).resolve().parents[1] / "tools/stand/audit_stock.py"
spec = importlib.util.spec_from_file_location("audit_stock", tool)
audit_stock = importlib.util.module_from_spec(spec)
spec.loader.exec_module(audit_stock)


def test_stock_audit_compares_header_and_shared_library(tmp_path):
    library = tmp_path / "usr/lib64/libsample.so.5"
    library.parent.mkdir(parents=True)
    library.write_bytes(b"from disc")
    files = ["/usr/lib64/libsample.so.5\t" + hashlib.sha256(library.read_bytes()).hexdigest()]
    packages = ["sample-1.x86_64 " + "a"*64]
    trusted = audit_stock.index(packages)
    assert not audit_stock.audit(tmp_path, trusted, packages, files)["differences"]
    library.write_bytes(b"modified")
    (library.parent/"libnew.so").write_bytes(b"untracked")
    changed = ["sample-1.x86_64 " + "b"*64]
    errors = audit_stock.audit(tmp_path, trusted, changed, files)["differences"]
    assert len(errors) == 3
    with pytest.raises(ValueError):
        audit_stock.index([])


def test_stock_audit_follows_only_standard_library_layout(tmp_path):
    (tmp_path/"usr/lib64").mkdir(parents=True)
    (tmp_path/"lib64").symlink_to("usr/lib64")
    (tmp_path/"usr/lib64/libc.so.6").write_bytes(b"system")
    (tmp_path/"ld.so.cache").write_bytes(b"cache")
    packages = ["sample-1.x86_64 "+"a"*64]
    data = audit_stock.audit(tmp_path, audit_stock.index(packages), packages,
                             ["/lib64/libc.so.6\t"+hashlib.sha256(b"system").hexdigest()])
    assert data["checked_files"] == 1 and not data["differences"]
