"""NetworkManager. Только видимые сети и временные подключения в памяти."""
from __future__ import annotations


def networks():
    import gi
    gi.require_version("NM", "1.0")
    from gi.repository import NM
    client = NM.Client.new(None)
    devices = [d for d in client.get_devices() if isinstance(d, NM.DeviceWifi)]
    result = {}
    for device in devices:
        device.request_scan_async(None, None, None)
        for ap in device.get_access_points():
            if not ap.get_ssid():
                continue
            flags = ap.get_rsn_flags() | ap.get_wpa_flags()
            # NM_802_11_AP_SEC_KEY_MGMT_PSK и NM_802_11_AP_FLAGS_PRIVACY
            # Имена перечислений NetworkManager в typelib начинаются с 80211.
            if flags and not int(flags) & 0x100:
                continue
            try:
                name = bytes(ap.get_ssid().get_data()).decode("utf-8")
            except UnicodeError:
                continue
            if not name or not name.isprintable():
                continue
            locked = bool(flags or int(ap.get_flags()) & 1)
            result[ap.get_bssid()] = (name, locked, device.get_path(), ap.get_path())
    return result


def perform(request):
    from gi.repository import Gio, GLib
    visible = networks()
    if request["cmd"] == "wifi":
        return {"networks": [dict(id=key, name=name, locked=locked)
                             for key, (name, locked, *_) in visible.items()]}
    name, locked, device, ap = visible[request["id"]]
    variant = GLib.Variant
    settings = {
        "connection": {"type": variant("s", "802-11-wireless"), "id": variant("s", name),
                       "autoconnect": variant("b", False)},
        "802-11-wireless": {"ssid": variant("ay", name.encode())},
    }
    if locked:
        password = request["password"]
        if not isinstance(password, str) or not 8 <= len(password) <= 63:
            return {"error": "wifi_password"}
        settings["802-11-wireless-security"] = {"key-mgmt": variant("s", "wpa-psk"),
                                                "psk": variant("s", password)}
    bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
    bus.call_sync("org.freedesktop.NetworkManager", "/org/freedesktop/NetworkManager",
                  "org.freedesktop.NetworkManager", "AddAndActivateConnection2",
                  variant("(a{sa{sv}}ooa{sv})", (settings, device, ap, {"persist": variant("s", "volatile")})),
                  None, Gio.DBusCallFlags.NONE, 8000, None)
    return {"requested": True}
