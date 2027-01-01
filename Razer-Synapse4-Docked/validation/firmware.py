import email.message
import hashlib
import json
import socket
import tempfile
import unittest
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from tools import device_firmware as fw
from tools import firmware_proxy as route

MODEL = 170
NAME = "Basilisk V3 Pro"
URL = "https://apps.razer.com/synapse/products/170/mw/manifest.json"
CATALOG = {MODEL: {"aliases": [NAME], "urls": [URL]}}


def manifest(**fields):
    return json.dumps(dict(deviceName="Razer " + NAME, version="0.0.14", **fields)).encode()


SOURCE = manifest(latestFirmwareInfo=dict(
    version="2.50.3.0", severity="warning", guide="https://rzr.to/4fkm21",
    requiredConnectedDevices=[207]
))


class FirmwareTest(unittest.TestCase):
    def test_version_boundary(self):
        data = fw.from_saved(SOURCE, hashlib.sha256(SOURCE).hexdigest(), MODEL, [NAME])
        self.assertEqual(data["version"], "2.50.3.0")
        self.assertEqual(data["requiredConnectedDevices"], [207])
        self.assertEqual(fw.listing(manifest(), MODEL, [NAME]), {"status": "absent"})
        with self.assertRaises(ValueError):
            fw.from_saved(SOURCE, "0"*64, MODEL, [NAME])
        with self.assertRaises(ValueError):
            fw.listing(SOURCE, 153, ["Basilisk V3"])

    def test_receiver_and_policy(self):
        self.assertEqual(fw.resolve_id("00AB"), MODEL)
        self.assertEqual(fw.resolve_id("dec:170"), MODEL)
        self.assertIn(MODEL, fw.catalog())
        with patch("bypass.enabled", return_value=False), patch.object(fw, "fetch_listing") as fetch:
            with self.assertRaises(PermissionError):
                fw.check(MODEL)
            self.assertIsNone(fw.scheduled())
            fetch.assert_not_called()

    def test_schedule_selection(self):
        second = URL.replace("/170/", "/153/")
        items = {**CATALOG, 153: {"aliases": ["Basilisk V3"], "urls": [second]}}
        with tempfile.TemporaryDirectory() as tmp, patch("bypass.enabled", return_value=True), \
                patch.object(fw, "cache_dir", return_value=Path(tmp)), \
                patch.object(fw, "catalog", return_value=items), \
                patch("usage.requested_models", return_value={"170"}), \
                patch("usage.read_settings") as settings, patch.object(fw, "fetch_listing") as fetch:
            settings.return_value = {"acquisition":"paused", "scope":"requested"}
            self.assertIsNone(fw.scheduled())
            fetch.assert_not_called()
            settings.return_value["acquisition"] = "automatic"
            fetch.return_value = SOURCE
            self.assertEqual(fw.scheduled()["pid"], "00AA")
            self.assertIsNone(fw.scheduled())
            fetch.assert_called_once_with(MODEL)
            settings.return_value["scope"] = "full"
            fetch.return_value = json.dumps({"deviceName":"Basilisk V3"}).encode()
            self.assertEqual(fw.scheduled()["pid"], "0099")
            self.assertIsNone(fw.scheduled())
            self.assertEqual(fetch.call_count, 2)

    def test_cache_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "00AA.json"
            base = {"pid": "00AA"}
            value = {**base, "attempt": 1, "checked": fw.stamp(1), "online": {"version": "bad"}}
            fw.atomic_json(path, value)
            self.assertEqual(fw.saved(root, MODEL), base)
            path.unlink()
            target = root / "other"
            fw.atomic_json(target, {**value, "online": {"version": "1.0"}})
            path.symlink_to(target)
            self.assertEqual(fw.saved(root, MODEL), base)

    def test_strict_input(self):
        for value in (True, -1, 0, 65536, "170/../../", "170?x=1"):
            with self.assertRaises(ValueError):
                fw.product_path(value)
        with self.assertRaises(ValueError):
            fw.decode(b'{"x":0,"x":1}')
        with self.assertRaises(ValueError):
            fw.decode(b" " * (fw.LIMIT + 1))
        raw = manifest(latestFirmwareInfo={
            "versionDevice": "1.4.2", "versionDongle": "1.2.1",
            "guide": "https://rzr.to.example.org/abc", "url": "file:///local"
        })
        row = fw.listing(raw, 170, [NAME])
        self.assertNotIn("guide", row)
        self.assertEqual(row["versionDongle"], "1.2.1")
        with self.assertRaises(ValueError):
            fw.listing(manifest(latestFirmwareInfo={
                "version": "1.2", "requiredConnectedDevices": [True]
            }), 170, [NAME])

    def test_catalog_and_read_only_browse(self):
        catalog = fw.firmware_catalog([
            (170, [NAME], [URL]), (171, [NAME], [URL]),
            (678, ["Huntsman V3 Pro"], [URL.replace("/170/", "/678/").replace("/mw/", "/ui/")])
        ])
        self.assertEqual(list(catalog), [170])
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name) / "listings"
            fetch = Mock(return_value=SOURCE)
            reader = Mock(return_value=(SOURCE, hashlib.sha256(SOURCE).hexdigest()))
            row = fw.inventory_entry(folder, 170, catalog, reader)
            self.assertFalse(folder.exists())
            self.assertEqual(row["local"]["version"], "2.50.3.0")
            self.assertIsNone(fw.inventory_entry(folder, 171, catalog, reader))
            reader.assert_called_once_with(URL)
            fw.maintenance_step(folder, [171], catalog, lambda: True, fetch)
            fw.maintenance_step(folder, [170], catalog, lambda: False, fetch)
            fetch.assert_not_called()
            for _ in range(2):
                fw.maintenance_step(folder, [170, 171], catalog, lambda: True, fetch)
            fetch.assert_called_once_with(MODEL)

    def test_scope_and_cache(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name) / "listings"
            fetch = Mock(return_value=SOURCE)
            with self.assertRaises(PermissionError):
                fw.refresh(folder, MODEL, CATALOG, lambda: False, fetch)
            with self.assertRaises(ValueError):
                fw.refresh(folder, 171, CATALOG, lambda: True, fetch)
            fetch.assert_not_called()
            args = (folder, MODEL, CATALOG, lambda: True, fetch)
            row = fw.refresh(*args)
            fw.refresh(*args, manual=True)
            fetch.assert_called_once_with(MODEL)
            row["attempt"] = 0
            fw.atomic_json(folder / "00AA.json", row)
            fetch.side_effect = TimeoutError()
            failed = fw.refresh(*args)
            self.assertIn("failed", failed)
            self.assertEqual(row["online"], failed["online"])
            self.assertEqual(row["checked"], failed["checked"])


def request():
    headers = email.message.Message()
    headers["Host"] = "apps.razer.com:443"
    headers["Proxy-Connection"] = "Keep-Alive"
    return SimpleNamespace(
        command="CONNECT", path="apps.razer.com:443", request_version="HTTP/1.1",
        headers=headers, client_address=("192.168.8.17", 57469), connection=Mock(),
        wfile=BytesIO(), send_response_only=Mock(), send_header=Mock(), end_headers=Mock()
    )


class RoutingTest(unittest.TestCase):
    def test_access(self):
        with tempfile.TemporaryDirectory() as directory:
            rule = Path(directory) / "client"
            check = lambda h: route.permitted(h, rule, lambda: True)
            self.assertFalse(check(request()))
            route.set_client(rule, "192.168.8.17")
            self.assertTrue(check(request()))
            self.assertFalse(route.permitted(request(), rule, lambda: False))
            for attr, value in (
                ("path", "apps.razer.com:80"), ("path", "apps.razer.com:443/"),
                ("path", "apps.razer.com.example.org:443"), ("path", "127.0.0.1:443"),
                ("path", "id.razer.com:443"), ("client_address", ("192.168.8.18", 80))
            ):
                h = request()
                setattr(h, attr, value)
                self.assertFalse(check(h))
            for key in ("Cookie", "Proxy-Authorization", "Authorization", "Host",
                        "Transfer-Encoding", "Content-Length", "X-Forwarded-For"):
                h = request()
                h.headers[key] = "0"
                self.assertFalse(check(h))
            route.set_client(rule, None)
            self.assertFalse(check(request()))

    def test_relay(self):
        with tempfile.TemporaryDirectory() as directory:
            rule = Path(directory) / "client"
            route.set_client(rule, "192.168.8.17")
            remote, other = socket.socketpair()
            with remote, other:
                dial, relay = Mock(return_value=remote), Mock()
                h = request()
                h.command = "GET"
                self.assertFalse(route.connect(h, rule, lambda: True, dial, Mock(), relay))
                dial.assert_not_called()
                h.command = "CONNECT"
                self.assertTrue(route.connect(h, rule, lambda: True, dial,
                    lambda sock: "apps.razer.com", relay))
                dial.assert_called_once_with("apps.razer.com")
                relay.assert_called_once_with(h.connection, remote, "apps.razer.com")
            remote, other = socket.socketpair()
            with remote, other:
                relay = Mock()
                route.connect(request(), rule, lambda: True, lambda host: remote,
                    lambda sock: "another.example", relay)
                relay.assert_not_called()


if __name__ == "__main__":
    unittest.main()
