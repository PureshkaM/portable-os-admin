from types import SimpleNamespace
import pytest
from portable_os_admin import rutoken as rt
from portable_os_admin.install import devices, machine_binding, token_boot
from portable_os_admin.config.schema import InstallConfig


def test_usb_parent_not_a_slot_number(tmp_path):
    p = tmp_path / "usb"/"3-2"/"3-2:1.0"/"device"
    p.mkdir(parents=True)
    usb = p.parents[1]
    for name,value in dict(idVendor="0a89",idProduct="0030",serial="0000000049426E48").items():
        (usb/name).write_text(value)
    entry = dict(type="disk",serial="49426e48")
    assert devices.rutoken_serial(p.parent,entry)=="49426e48"
    entry["serial"]="aaaa0000"
    assert devices.rutoken_serial(p.parent,entry)=="unknown"
    (usb/"idVendor").write_text("aaaa")
    assert not devices.rutoken_serial(p.parent,entry)


def test_wrong_duplicate_or_missing_chip_never_logs_in():
    t = rt.Token()
    device = (0,"49426e48",SimpleNamespace(flags=128))
    for slots, flash in [([], True),([device], False),([device, device],True)]:
        t.devices=lambda: iter(slots)
        with pytest.raises(rt.TokenError):
            t.select("49426e48",flash)
    for flags in (0x483, 0x407, 0x40b, 0x40c):
        with pytest.raises(rt.TokenError):
            rt.require_personal_pins(SimpleNamespace(flags=flags))


def test_flash_release_does_not_fall_back_to_password():
    config=InstallConfig.create_baseline("test","redos")
    script=machine_binding.dracut_unlock_script(config,"mapped")
    assert 'mkdir /run/poa-token-attempt' in script
    assert 'printf \'%s\' "$pin" | /usr/bin/python3 -ISB /poa/rutoken.py' in script
    assert 'POA_TOKEN_NONCE' in script
    import subprocess
    subprocess.run(["sh","-n"],input=script,text=True,check=True)
    subprocess.run(["bash","-n"],input=token_boot.SETUP,text=True,check=True)


def test_recovery_is_local_and_never_uses_format(monkeypatch):
    calls=[]
    class Mock:
        def __enter__(self):return self
        def __exit__(self,*args):pass
        session=1
        def select(self,s,f):return SimpleNamespace(flags=5,ulMinUserPinLen=6,ulMaxUserPinLen=64)
        def login(self,pin,*,so):assert so and pin=="example-so"
        def call(self,name,*args):calls.append(name)
    monkeypatch.setattr(rt,"Token",Mock)
    rt.reset_pin("49426e48",True,"example-so","NewSecret19")
    rt.reset_pin("49426e48",True,"example-so","",unblock_only=True)
    assert calls==["C_InitPIN","C_EX_UnblockUserPIN"]


def test_changed_factory_state_or_last_try_never_reaches_login():
    import ctypes

    def simulate(flags, remaining, supplied, so=False):
        token = rt.Token()
        token.slot = rt.ULONG(0)
        token.serial = "1234abcd"
        token.info = SimpleNamespace(flags=flags, ulMinUserPinLen=6, ulMaxUserPinLen=32,
                                     ulMinAdminPinLen=6, ulMaxAdminPinLen=32)
        commands = []

        def call(name, *args):
            commands.append(name)
            if name == "C_GetTokenInfo":
                ctypes.cast(args[1], ctypes.POINTER(rt.TokenInfo)).contents.serialNumber = b"1234abcd"
            if name == "C_EX_GetTokenInfoExtended":
                status = ctypes.cast(args[1], ctypes.POINTER(rt.TokenInfoExtended)).contents
                status.flags = flags
                status.ulMaxAdminRetryCount = status.ulMaxUserRetryCount = 10
                status.ulAdminRetryCountLeft = status.ulUserRetryCountLeft = remaining

        token.call = call
        with pytest.raises(rt.TokenError):
            token.login(supplied, so=so)
        assert "C_Login" not in commands

    simulate(0x483, 9, "12345678")
    simulate(0x48F, 10, "12345678")
    simulate(0x483, 9, "87654321", so=True)
    simulate(0x48F, 1, "personal")
    simulate(0x48F, 0, "personal", so=True)


def test_driver_is_optional_but_must_match_verified_bytes(tmp_path, monkeypatch):
    from portable_os_admin.errors import InstallError
    import hashlib
    driver = tmp_path/"module.so"
    monkeypatch.setattr(token_boot, "DRIVER", driver)
    assert token_boot.components() == {}
    driver.write_bytes(b"test")
    with pytest.raises(InstallError):
        token_boot.components()
    monkeypatch.setattr(token_boot, "DIGEST", hashlib.sha256(b"test").hexdigest())
    files = token_boot.components()
    assert files["usr/lib64/librtpkcs11ecp.so"] == (b"test", 0o755)
    assert 'do_strip="no"' in files["etc/dracut.conf.d/92-poa-token.conf"][0]
    assert "libpcsclite_real.so.1" in token_boot.SETUP and "SocketMode=0600" in token_boot.SETUP
    assert "lsinitrd -f" in token_boot.VERIFY


def test_a_malformed_rutoken_serial_is_not_an_ordinary_disk(tmp_path):
    usb = tmp_path / "usb"
    child = usb / "interface"
    (child / "device").mkdir(parents=True)
    (usb / "idVendor").write_text("0a89")
    (usb / "idProduct").write_text("0030")
    assert devices.rutoken_serial(child, {"type": "disk"}) == "unknown"
    (usb / "serial").write_text("invalid")
    assert devices.rutoken_serial(child, {"type": "disk"}) == "unknown"
