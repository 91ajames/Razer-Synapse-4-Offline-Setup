"""Read firmware listings separately from the installation and recovery stores."""
from __future__ import annotations

import datetime as dt
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import stat
import tempfile
import time

HOST = "apps.razer.com"
LIMIT = 1 << 20
VERSION = re.compile(r"\d{1,6}(?:\.\d{1,6}){1,5}", re.ASCII)
GUIDE = re.compile(r"https://rzr\.to/[A-Za-z0-9_-]{1,64}")
AGE = 86400


def product_path(model: int) -> str:
    if type(model) is not int or not 0 < model <= 65535:
        raise ValueError("Invalid model ID")
    return f"/synapse/products/{model}/mw/manifest.json"


def load_unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate manifest field")
        result[key] = value
    return result


def decode(raw: bytes):
    if len(raw) > LIMIT:
        raise ValueError("Manifest too large")
    obj = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=load_unique)
    if not isinstance(obj, dict):
        raise ValueError("Invalid manifest")
    return obj


def listing(raw: bytes, model: int, aliases):
    """Accept one product manifest. Never interpret a driver revision as firmware."""
    product_path(model)
    manifest = decode(raw)
    name = manifest.get("deviceName")
    if not isinstance(name, str) or not name.strip() or len(name) > 200:
        raise ValueError("Missing product name")

    def normalize(value):
        return " ".join(value.split()).casefold().removeprefix("razer ")

    if normalize(name) not in {normalize(x) for x in aliases if isinstance(x, str)}:
        raise ValueError("Different product")
    if type(manifest.get("productId")) is int and manifest["productId"] != model:
        raise ValueError("Different product ID")
    return _fields(manifest.get("latestFirmwareInfo"))


def _fields(firmware):
    result = {"status": "absent"}
    if firmware is None:
        return result
    if not isinstance(firmware, dict):
        raise ValueError("Unexpected firmware listing")
    for field in ("versionDevice", "versionDongle", "version"):
        v = firmware.get(field)
        if v is None or v == "":
            continue
        if not isinstance(v, str) or not VERSION.fullmatch(v):
            raise ValueError("Unrecognized firmware version")
        result[field] = v
    if not any(k in result for k in ("versionDevice", "versionDongle", "version")):
        raise ValueError("No firmware version")
    result["status"] = "listed"
    req = firmware.get("requiredConnectedDevices")
    if req is None:
        req = []
    if not isinstance(req, list) or len(req) > 64 or any(
        type(x) is not int or not 0 < x <= 65535 for x in req
    ):
        raise ValueError("Unrecognized firmware conditions")
    result["requiredConnectedDevices"] = list(dict.fromkeys(req))
    severity = firmware.get("severity")
    if isinstance(severity, str) and re.fullmatch("[A-Za-z -]{1,40}", severity):
        result["severity"] = severity
    for field in ("guide", "url"):
        candidate = firmware.get(field)
        if isinstance(candidate, str) and GUIDE.fullmatch(candidate):
            result["guide"] = candidate
            break
    return result


def from_saved(raw, sha256, model, aliases):
    if len(raw) > LIMIT or hashlib.sha256(raw).hexdigest() != sha256:
        raise ValueError("Manifest differs from its resource index")
    return listing(raw, model, aliases)


def read_public(model, dial_public, record_transfer):
    """Request only the exact public manifest. No cookies, redirects or user headers."""
    path = product_path(model)
    context = ssl.create_default_context()
    deadline = time.monotonic() + 12

    def left():
        seconds = deadline - time.monotonic()
        if seconds <= 0:
            raise TimeoutError("Manifest check timed out")
        return seconds

    data = bytearray()
    try:
        with dial_public(HOST) as sock:
            sock.settimeout(left())
            with context.wrap_socket(sock, server_hostname=HOST) as tls:
                tls.settimeout(left())
                tls.sendall((
                    f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\n"
                    "Accept: application/json\r\nAccept-Encoding: identity\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii"))
                with http.client.HTTPResponse(tls) as res:
                    res.begin()
                    if res.status != 200:
                        raise ValueError(f"HTTP {res.status}")
                    if res.headers.get("Content-Encoding", "identity").lower() != "identity":
                        raise ValueError("Unsupported encoding")
                    if res.length is not None and res.length > LIMIT:
                        raise ValueError("Manifest too large")
                    while len(data) <= LIMIT:
                        tls.settimeout(left())
                        part = res.read1(min(LIMIT + 1 - len(data), 65536))
                        if not part:
                            break
                        data.extend(part)
                    if len(data) > LIMIT or res.length not in (None, 0):
                        raise ValueError("Invalid manifest size")
                    return bytes(data)
    finally:
        if data:
            record_transfer(len(data))


def stamp(unix):
    return dt.datetime.fromtimestamp(unix, dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def atomic_json(path, value):
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            json.dump(value, output, allow_nan=False, separators=(",", ":"))
            output.flush()
            os.fsync(output.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


def saved(folder, model):
    product_path(model)
    base = {"pid": f"{model:04X}"}
    if folder.is_symlink():
        return base
    try:
        path = folder / (base["pid"] + ".json")
        with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
            if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                return base
            raw = f.read(16385)
        if len(raw) > 16384:
            return base
        record = decode(raw)
        if (set(record) - {"pid", "online", "checked", "failed", "attempt"}
                or type(record.get("attempt")) is not int or record.get("pid") != base["pid"]):
            return base
        for field in ("checked", "failed"):
            if field in record and not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2} UTC", str(record[field])):
                return base
        if "online" in record:
            info = record["online"]
            if not isinstance(info,dict) or "checked" not in record:
                return base
            if info != {"status":"absent"}:
                record["online"] = _fields(info)
        return record
    except (OSError, ValueError, RecursionError):
        return base


def refresh(folder, model, catalog, online, fetch, *, manual=False):
    """Caller supplies the catalog keyed by canonical model ID and current online policy."""
    target = "https://" + HOST + product_path(model)
    item = catalog.get(model)
    if not item or target not in item["urls"]:
        raise ValueError("No matching middleware manifest")
    if not online():
        raise PermissionError("Online checks are off")
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    if folder.is_symlink():
        raise OSError("Invalid firmware folder")
    lock = os.open(folder / ".check.lock", os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(lock, "w") as guard:
        if not stat.S_ISREG(os.fstat(lock).st_mode):
            raise OSError("Invalid firmware lock")
        fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
        record = saved(folder, model)
        now = int(time.time())
        last = record.get("attempt")
        if type(last) is int and 0 <= now - last < (30 if manual else AGE):
            return record
        if not online():
            raise PermissionError("Online checks are off")
        record["attempt"] = now
        try:
            result = listing(fetch(model), model, item["aliases"])
        except (ValueError, OSError, http.client.HTTPException, RecursionError):
            record["failed"] = stamp(now)
        else:
            record.update(checked=stamp(now), online=result)
            record.pop("failed", None)
        atomic_json(folder / (record["pid"] + ".json"), record)
        return record


def firmware_catalog(records):
    """Read canonical model IDs, aliases, and absolute URLs from catalog records."""
    catalog = {}
    for model, aliases, urls in records:
        target = "https://" + HOST + product_path(model)
        if target not in urls:
            continue
        item = catalog.setdefault(model, {"aliases":set(), "urls":{target}})
        item["aliases"].update(x for x in aliases if isinstance(x, str) and x.strip())
    return {model:item for model,item in catalog.items() if item["aliases"]}


def inventory_entry(folder, model, catalog, indexed_resource):
    """The resource reader returns (raw bytes, indexed digest) or None, with no HTTP."""
    if model not in catalog:
        return None
    row = saved(folder, model)
    row.pop("attempt", None)
    try:
        entry = indexed_resource("https://" + HOST + product_path(model))
        if entry is not None:
            raw, digest = entry
            row["local"] = from_saved(raw, digest, model, catalog[model]["aliases"])
    except (ValueError, OSError, RecursionError):
        row["localUnavailable"] = True
    return row


def maintenance_step(folder, active_ids, catalog, online, fetch):
    """Limit each normal cycle to the oldest eligible model already in scope."""
    if not online():
        return None
    now = int(time.time())
    due = []
    for model in set(active_ids) & catalog.keys():
        age = saved(folder, model).get("attempt")
        if type(age) is not int or age > now or now - age >= AGE:
            due.append((age if type(age) is int and age <= now else 0, model))
    if not due:
        return None
    model = min(due)[1]
    try:
        return refresh(folder, model, catalog, online, fetch)
    except (OSError, ValueError):
        return None


def catalog(*, manual=False):
    from tools import device_inventory, device_catalogue
    data = device_inventory.snapshot()
    urls = {url for record in data["files"].values() if record["kind"] == "manifest"
            for url in record["urls"]}
    if manual:
        from tools.device_references import ARTICLES
        urls.update("https://" + HOST + product_path(int(pid, 16))
                    for pid, row in ARTICLES.items() if row[0] == 'Candidate')
    return firmware_catalog(
        (int(pid, 16), [device["name"], *device_catalogue.ALTERNATE_NAMES.get(pid, ())], urls)
        for pid, device in data["devices"].items() if int(pid, 16)
    )


def resolve_id(value):
    from tools import device_details, device_inventory
    pid = device_inventory.normalize(value)
    item = device_inventory.snapshot()["devices"].get(pid)
    if not item:
        raise ValueError("Unknown device ID")
    return int(device_details.model_id(pid, item), 16)


def cache_dir():
    import usage
    return usage.control() / "firmware-listings"


def local_reader(delivered=None):
    """Take one index snapshot per view. Prefer the active revision at the exact URL."""
    import graph_discovery as graph
    import server
    import recovery
    from tools import device_delivery as delivery
    try:
        index = graph.Inventory()
        if not isinstance(index.index, dict):
            raise ValueError("Invalid package index")
    except (OSError, ValueError, RecursionError):
        index = None
    try:
        if delivered is None:
            delivered = delivery.ready()
        paths = delivery.inventory() if delivered else {}
    except delivery._ERRORS:
        delivered, paths = {}, {}
    overlays = []
    if server.OVERLAY_ENABLED:
        for loader in server.activation.loaders():
            overlays.append(loader.current())

    def read(url):
        item = next((rows[url] for rows in overlays if url in rows), None)
        if not item and index and url in index.index:
            rec = index.index[url]
            if (not isinstance(rec, dict) or rec.get("status", 200) != 200 or
                    type(rec.get("bytes")) is not int or not 0 < rec["bytes"] <= LIMIT):
                raise ValueError("Invalid local record")
            state, raw = index.body(url)
            if state != "verified":
                raise ValueError("Invalid local middleware resource")
            return raw, rec["sha256"]
        if not item:
            item = recovery.read_record(recovery.ROOT, url)
        if item:
            path, rec, _ = item
            size = rec.get("bytes")
            if (rec.get("source") != url or rec.get("status", 200) != 200 or
                    type(size) is not int or not 0 < size <= LIMIT or path.is_symlink()):
                raise ValueError("Invalid active record")
            with path.open("rb") as stream:
                raw = stream.read(LIMIT+1)
            if len(raw) != size:
                raise ValueError("Invalid active size")
            return raw, rec.get("sha256")
        digest = delivered.get(url)
        if digest in paths:
            record = delivery.reference()[0][digest]
            if not 0 < record["bytes"] <= LIMIT:
                raise ValueError("Invalid archive size")
            with delivery.open_resource(paths[digest], digest, record["bytes"]) as stream:
                return stream.read(LIMIT+1), digest
        return None
    return read


def attach(data, delivered):
    import bypass
    from tools import device_delivery
    known = catalog(manual=True)
    folder = cache_dir()
    try:
        reader = local_reader(delivered)
    except device_delivery._ERRORS:
        reader = lambda url: None
    data["firmware"] = {f"{model:04X}": inventory_entry(folder, model, known, reader)
                        for model in known}
    data["firmware_checks"] = bypass.enabled()


def fetch_listing(model):
    import bypass
    import data_farm
    if not bypass.enabled():
        raise PermissionError("Online checks are off")
    return read_public(model, bypass._dial_public, lambda n: data_farm.count("updates", n))


def check(model):
    import bypass
    row = refresh(cache_dir(), model, catalog(manual=True), bypass.enabled, fetch_listing, manual=True)
    return {k:v for k,v in row.items() if k in ("pid","online","checked","failed")}


def scheduled():
    import bypass
    import usage
    if not bypass.enabled():
        return
    prefs = usage.read_settings()
    if prefs["acquisition"] != "automatic":
        return
    known = catalog()
    ids = known if prefs["scope"] == "full" else {int(x) for x in usage.requested_models()}
    return maintenance_step(cache_dir(), ids, known, bypass.enabled, fetch_listing)


def proxy_command(args):
    import bypass
    from tools import firmware_proxy as proxy
    policy = proxy.preference()
    if args == ["off"]:
        proxy.set_client(policy, None)
    elif len(args) == 2 and args[0] == "allow":
        if not bypass.enabled():
            raise ValueError("Secure mode is required")
        proxy.set_client(policy, args[1])
    elif args not in ([], ["status"]):
        raise ValueError("Use firmware proxy status | allow <client IPv4> | off")
    ip = proxy.allowed_client(policy) if bypass.enabled() else None
    print("Firmware proxy  |  " + (f"Secure  |  {ip} to {HOST}:443  |  paths hidden" if ip else "Off"))
    return 0


def main(args):
    import data_farm
    from tools import device_inventory
    try:
        if args[:1] == ["proxy"]:
            return proxy_command(args[1:])
        if not args or args in (["--help"], ["-h"]):
            print("razer firmware PID  |  firmware check PID  |  firmware proxy status | allow <client IPv4> | off")
            print("Use a catalog PID like 00AB or dec:170. Checking sends the model ID to Razer.")
            return 0
        manual = args[:1] == ["check"]
        if len(args) != 1 + int(manual):
            raise ValueError("Use firmware --help")
        model = resolve_id(args[-1])
        known = catalog(manual=True)
        key = f"{model:04X}"
        print(f"{device_inventory.snapshot()['devices'][key]['name']}  |  Model 0x{key} / {model}")
        if model not in known:
            print("No catalog middleware manifest for this model.")
            return int(manual)
        if manual:
            data_farm.ACTIVE = True
            try:
                check(model)
            finally:
                data_farm.flush()
        row = inventory_entry(cache_dir(), model, known, local_reader())
        print("https://" + HOST + product_path(model))
        for field, label in (("local", "Saved manifest"), ("online", "Last successful check")):
            if field in row:
                print(label, row.get("checked","") if field=="online" else "", json.dumps(row[field], ensure_ascii=True))
        if not ("local" in row or "online" in row):
            print("No verified listing saved. Use firmware check " + key + " for an online check.")
        if row.get("failed"):
            print("Last check failed", row["failed"])
            return int(manual)
        return 0
    except (ValueError, OSError) as exc:
        print("Firmware:", str(exc) if isinstance(exc, ValueError) else "Unavailable. Check mode, control storage or a concurrent check.")
        return 1
