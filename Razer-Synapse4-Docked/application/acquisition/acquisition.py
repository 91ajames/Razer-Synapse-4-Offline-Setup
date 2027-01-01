# Public resource acquisition and preservation.
from tools import resolvers
import data_farm
import farm_maintenance
import json
import compatibility
import xml.etree.ElementTree as ET
import re
import socket
import ipaddress
import http.client
from urllib.parse import urlsplit, parse_qs, urljoin, quote, unquote
from html.parser import HTMLParser
import binascii
import hashlib
import os
import secrets
from datetime import datetime, timezone
import logging
import ssl
import threading
import time
from pathlib import Path


def _decode_wire(value, validate=False):
    if isinstance(value, str):
        try:
            value = value.encode('ascii')
        except UnicodeEncodeError as exc:
            raise ValueError('string argument should contain only ASCII characters') from exc
    return binascii.a2b_base64(value, strict_mode=validate)


def _decode_urlsafe(value):
    if isinstance(value, str):
        try:
            value = value.encode('ascii')
        except UnicodeEncodeError as exc:
            raise ValueError('string argument should contain only ASCII characters') from exc
    return _decode_wire(value.translate(bytes.maketrans(b'-_', b'+/')))


def _encode_wire(value):
    return binascii.b2a_base64(value, newline=False)




USER_AGENT = 'Razer-Resource-Preservation/0.20'
ROOT = Path(os.environ.get('RAZER_DATA_DIR', '/data')).resolve()


TLS_HOSTS = (
    'cdn.razersynapse.com',
    'manifest-assets.razersynapse.com',
    'discovery.razerapi.com',
    'discovery3.razerapi.com',
    'manifest.razerapi.com',
    'manifest3.razerapi.com',
    'app-assets.razer.com',
    'apps.razer.com',
)


LOG = ROOT / 'Log.txt'


REFRESH_RESOURCES = False


DISCOVERY_URL = 'https://discovery3.razerapi.com/api/v1/endpoints'


MANIFEST_TARGET = ('/api/v1/releases/fGWFx8cI/tags/prod/products?'
                   'os=WINDOWS&osver=11&arch=64&mfr=System%20manufacturer&'
                   'model=System%20Product%20Name0&sku=SKU&l=en-US')


MANIFEST_URL = 'https://manifest3.razerapi.com' + MANIFEST_TARGET


MANIFEST_WINDOWS10_URL = MANIFEST_URL.replace('osver=11','osver=10')
PRODUCT_CATALOG_URLS = (MANIFEST_URL, MANIFEST_WINDOWS10_URL)
API_BOOTSTRAP_URLS = (DISCOVERY_URL, *PRODUCT_CATALOG_URLS)


RELEASE_NOTES_API = 'https://apps.razer.com/api/release-notes?app=synapse&os=windows'


RELEASE_NOTES_VERSION_TEMPLATE = 'https://apps.razer.com/api/release-notes?version={version}&app=synapse&os=windows'


RELEASE_NOTES_SNAPSHOT_URL = RELEASE_NOTES_VERSION_TEMPLATE.format(version='4.0.86.2610281118')


# Preserve the exact observed Chroma request independently.
CHROMA_RELEASE_NOTES_URL = 'https://apps.razer.com/api/release-notes?version=4.0.63.2610281118&app=chroma&os=windows'
RELEASE_NOTES_URLS = {RELEASE_NOTES_API, RELEASE_NOTES_SNAPSHOT_URL, CHROMA_RELEASE_NOTES_URL}


def release_notes_url(url):
    # Recognize previously acquired canonical public versions without dropping history.
    return compatibility.canonical_release_api(url) == url and url is not None


def register_current_release_notes_version():
    # Independently read the verified dashboard manifests. Missing or unfamiliar
    # Chroma schema must not inherit the Synapse version or guess a build number.
    for app, dashboard in (('synapse','synapse'),('chroma','chroma-app')):
        url = f'https://apps.razer.com/{dashboard}/dashboard/manifest.json'
        try:
            if not package_valid(url):
                continue
            manifest = json.loads(package_path(url).read_bytes())
            version, build = manifest.get('version'), manifest.get('buildVersion')
            if not isinstance(version,str) or not re.fullmatch(r'[0-9]{1,12}(?:\.[0-9]{1,12}){2}',version):
                continue
            # The established Synapse convention maps web-app major to product major 4.
            # For Chroma accept only the observed major convention, not a module 1.x version.
            if app=='chroma' and version.split('.')[0] not in ('0','4'):
                continue
            if not re.fullmatch(r'[0-9]{1,12}',str(build)):
                continue
            actual = '.'.join(['4'] + version.split('.')[1:] + [str(build)])
            candidate=f'https://apps.razer.com/api/release-notes?version={actual}&app={app}&os=windows'
            if compatibility.canonical_release_api(candidate)==candidate:
                RELEASE_NOTES_URLS.add(candidate)
                logger.info('RELEASE NOTES | MANIFEST VERSION | %s | %s',app,actual)
        except (OSError,ValueError,TypeError,AttributeError):
            logger.warning('RELEASE NOTES | MANIFEST VERSION UNAVAILABLE | %s',app)


logger = logging.getLogger('razer-synapse-4-buymecoffeee.com/HeyRed')


CDN = 'manifest-assets.razersynapse.com'


RESOURCE_ROOT = ROOT / 'Resources'


INDEX = RESOURCE_ROOT / 'visual_integrity.json'


MIME = {'.png': 'image/png', '.jpg': 'image/jpeg', '.mp4': 'video/mp4'}


MAX_VISUAL = 64 * 1024 * 1024


VERIFIED = {}


def visual_inventory(body):
    result = {}
    def add(url, folder, filename):
        if not url:
            return
        p = urlsplit(url)
        if (p.scheme != 'https' or p.netloc != CDN or p.query or p.fragment
                or not re.fullmatch(r'/[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+', p.path)
                or Path(p.path).suffix.lower() not in MIME):
            raise ValueError('Unexpected visual resource URL: ' + url)
        entry = (folder, filename)
        if p.path in result and result[p.path] != entry:
            raise ValueError('Conflicting visual mapping: ' + url)
        result[p.path] = entry
    for app in json.loads(body)['data']['items']:
        n, m = app['name'], app['metadata']
        add(m['icon_url'], 'AppIconCache', n + '.png')
        add(m['notification_icons']['default_url'], 'AppIconCache', n + '_toast_default.png')
        add(m['notification_icons']['uninstalled_url'], 'AppIconCache', n + '_toast_uninstall.png')
        for x in m['medias']:
            add(x['url'], 'MediaCache', n + '_' + x['url'].rsplit('/', 1)[-1])
        for x in m['unique_selling_points']:
            add(x['icon_url'], 'AppUspCache', n + '_' + x['icon_url'].rsplit('/', 1)[-1])
        for key in ('card_left_url', 'card_right_url', 'popup_url'):
            url = m['promotional_materials'][key]
            if url:
                add(url, 'AppPromotionCache', n + '_' + url.rsplit('/', 1)[-1])
    return result


VISUALS = {'/71Surround/logo.png': ('AppIconCache', 'SophieLite.png'),
 '/71Surround/media_1.png': ('MediaCache', 'SophieLite_media_1.png'),
 '/71Surround/media_2.png': ('MediaCache', 'SophieLite_media_2.png'),
 '/71Surround/toast_default.png': ('AppIconCache', 'SophieLite_toast_default.png'),
 '/71Surround/toast_delete.png': ('AppIconCache', 'SophieLite_toast_uninstall.png'),
 '/71Surround/usp_1.png': ('AppUspCache', 'SophieLite_usp_1.png'),
 '/71Surround/usp_2.png': ('AppUspCache', 'SophieLite_usp_2.png'),
 '/71Surround/usp_3.png': ('AppUspCache', 'SophieLite_usp_3.png'),
 '/Axon/Axon-ENG.png': ('AppPromotionCache', 'Sequoia_Axon-ENG.png'),
 '/Axon/logo.png': ('AppIconCache', 'Sequoia.png'),
 '/Axon/media_1.mp4': ('MediaCache', 'Sequoia_media_1.mp4'),
 '/Axon/media_2.mp4': ('MediaCache', 'Sequoia_media_2.mp4'),
 '/Axon/promo_ENG.jpg': ('AppPromotionCache', 'Sequoia_promo_ENG.jpg'),
 '/Axon/promo_card.mp4': ('AppPromotionCache', 'Sequoia_promo_card.mp4'),
 '/Axon/toast_default.png': ('AppIconCache', 'Sequoia_toast_default.png'),
 '/Axon/toast_delete.png': ('AppIconCache', 'Sequoia_toast_uninstall.png'),
 '/Axon/usp_1.png': ('AppUspCache', 'Sequoia_usp_1.png'),
 '/Axon/usp_2.png': ('AppUspCache', 'Sequoia_usp_2.png'),
 '/Axon/usp_3.png': ('AppUspCache', 'Sequoia_usp_3.png'),
 '/Axon/usp_4.png': ('AppUspCache', 'Sequoia_usp_4.png'),
 '/Chroma/logo.png': ('AppIconCache', 'Chroma.png'),
 '/Chroma/media_1.png': ('MediaCache', 'Chroma_media_1.png'),
 '/Chroma/media_2.png': ('MediaCache', 'Chroma_media_2.png'),
 '/Chroma/toast_default.png': ('AppIconCache', 'Chroma_toast_default.png'),
 '/Chroma/toast_delete.png': ('AppIconCache', 'Chroma_toast_uninstall.png'),
 '/Chroma/usp_1.png': ('AppUspCache', 'Chroma_usp_1.png'),
 '/Chroma/usp_2.png': ('AppUspCache', 'Chroma_usp_2.png'),
 '/Chroma/usp_3.png': ('AppUspCache', 'Chroma_usp_3.png'),
 '/Chroma/usp_4.png': ('AppUspCache', 'Chroma_usp_4.png'),
 '/Cortex/Cortex-ENG.png': ('AppPromotionCache', 'GameBooster2_Cortex-ENG.png'),
 '/Cortex/Cortex_880_500_US.jpg': ('AppPromotionCache', 'GameBooster2_Cortex_880_500_US.jpg'),
 '/Cortex/Cortex_Game_Clips_LWI_Marvel_Rivals_880_500.jpg': ('MediaCache',
                                                             'GameBooster2_Cortex_Game_Clips_LWI_Marvel_Rivals_880_500.jpg'),
 '/Cortex/Game_Clips_icon_80_80.png': ('AppUspCache', 'GameBooster2_Game_Clips_icon_80_80.png'),
 '/Cortex/logo.png': ('AppIconCache', 'GameBooster2.png'),
 '/Cortex/media_1.png': ('MediaCache', 'GameBooster2_media_1.png'),
 '/Cortex/media_2.png': ('MediaCache', 'GameBooster2_media_2.png'),
 '/Cortex/promo_card.png': ('AppPromotionCache', 'GameBooster2_promo_card.png'),
 '/Cortex/toast_default.png': ('AppIconCache', 'GameBooster2_toast_default.png'),
 '/Cortex/toast_delete.png': ('AppIconCache', 'GameBooster2_toast_uninstall.png'),
 '/Cortex/usp_1.png': ('AppUspCache', 'GameBooster2_usp_1.png'),
 '/Cortex/usp_2.png': ('AppUspCache', 'GameBooster2_usp_2.png'),
 '/Cortex/usp_3.png': ('AppUspCache', 'GameBooster2_usp_3.png'),
 '/Cortex/usp_4.png': ('AppUspCache', 'GameBooster2_usp_4.png'),
 '/StreamerCompanion/logo.png': ('AppIconCache', 'Alisha.png'),
 '/StreamerCompanion/media_1.png': ('MediaCache', 'Alisha_media_1.png'),
 '/StreamerCompanion/media_2.png': ('MediaCache', 'Alisha_media_2.png'),
 '/StreamerCompanion/toast_default.png': ('AppIconCache', 'Alisha_toast_default.png'),
 '/StreamerCompanion/toast_delete.png': ('AppIconCache', 'Alisha_toast_uninstall.png'),
 '/StreamerCompanion/usp_1.png': ('AppUspCache', 'Alisha_usp_1.png'),
 '/StreamerCompanion/usp_2.png': ('AppUspCache', 'Alisha_usp_2.png'),
 '/StreamerCompanion/usp_3.png': ('AppUspCache', 'Alisha_usp_3.png'),
 '/StreamerCompanion/usp_4.png': ('AppUspCache', 'Alisha_usp_4.png'),
 '/Synapse/logo.png': ('AppIconCache', 'Anne.png'),
 '/Synapse/media_1.png': ('MediaCache', 'Anne_media_1.png'),
 '/Synapse/media_2.png': ('MediaCache', 'Anne_media_2.png'),
 '/Synapse/toast_default.png': ('AppIconCache', 'Anne_toast_default.png'),
 '/Synapse/toast_delete.png': ('AppIconCache', 'Anne_toast_uninstall.png'),
 '/Synapse/usp_1.png': ('AppUspCache', 'Anne_usp_1.png'),
 '/Synapse/usp_2.png': ('AppUspCache', 'Anne_usp_2.png'),
 '/Synapse/usp_3.png': ('AppUspCache', 'Anne_usp_3.png'),
 '/THX/logo.png': ('AppIconCache', 'Sophie.png'),
 '/THX/media_1.png': ('MediaCache', 'Sophie_media_1.png'),
 '/THX/media_2.png': ('MediaCache', 'Sophie_media_2.png'),
 '/THX/toast_default.png': ('AppIconCache', 'Sophie_toast_default.png'),
 '/THX/toast_delete.png': ('AppIconCache', 'Sophie_toast_uninstall.png'),
 '/THX/usp_1.png': ('AppUspCache', 'Sophie_usp_1.png'),
 '/THX/usp_2.png': ('AppUspCache', 'Sophie_usp_2.png'),
 '/THX/usp_3.png': ('AppUspCache', 'Sophie_usp_3.png'),
 '/VirtualRingLight/logo.png': ('AppIconCache', 'Natalie.png'),
 '/VirtualRingLight/media_1.png': ('MediaCache', 'Natalie_media_1.png'),
 '/VirtualRingLight/media_2.png': ('MediaCache', 'Natalie_media_2.png'),
 '/VirtualRingLight/toast_default.png': ('AppIconCache', 'Natalie_toast_default.png'),
 '/VirtualRingLight/toast_delete.png': ('AppIconCache', 'Natalie_toast_uninstall.png'),
 '/VirtualRingLight/usp_1.png': ('AppUspCache', 'Natalie_usp_1.png'),
 '/VirtualRingLight/usp_2.png': ('AppUspCache', 'Natalie_usp_2.png'),
 '/VirtualRingLight/usp_3.png': ('AppUspCache', 'Natalie_usp_3.png')}


def resource_path(target):
    root = RESOURCE_ROOT.resolve()
    p = (root / CDN / target.lstrip('/')).resolve()
    if not p.is_relative_to(root / CDN):
        raise OSError('Resource path escapes mirror directory')
    return p


def valid_media(body, suffix):
    if suffix == '.png':
        return body.startswith(b'\x89PNG\r\n\x1a\n') and body.endswith(b'IEND\xaeB`\x82')
    if suffix == '.jpg':
        return body.startswith(b'\xff\xd8') and body.endswith(b'\xff\xd9')
    return len(body) >= 12 and body[4:8] == b'ftyp'


def public_cdn(host=CDN):
    if host not in PACKAGE_HOSTS:
        return False
    addresses = {ipaddress.ip_address(a[4][0]) for a in resolvers.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
    return bool(addresses) and all(a.is_global for a in addresses)


def fetch_visual(target):
    # Direct HTTPS, normal certificate/hostname verification, no proxy or redirects.
    conn = http.client.HTTPSConnection(CDN, timeout=15, context=ssl.create_default_context())
    resolvers.pin(conn)
    try:
        conn.connect()
        if not ipaddress.ip_address(conn.sock.getpeername()[0]).is_global:
            raise OSError('CDN connection is not a public IP; release HOSTS entry first')
        conn.request('GET', target, headers={'Accept-Encoding': 'identity', 'User-Agent': USER_AGENT})
        r = farm_maintenance.upstream_response(conn)
        if r.status != 200:
            raise OSError(f'Original CDN HTTP {r.status}; no redirect followed')
        if r.getheader('Content-Encoding', 'identity').lower() != 'identity':
            raise OSError('Unexpected content encoding')
        size = r.getheader('Content-Length')
        if size is not None and not 0 < int(size) <= MAX_VISUAL:
            raise OSError('Invalid or excessive Content-Length')
        body = data_farm.downloaded(r.read(MAX_VISUAL + 1),'updates','visuals')
        if len(body) > MAX_VISUAL or (size is not None and len(body) != int(size)):
            raise OSError('Response size mismatch')
        if not valid_media(body, Path(target).suffix.lower()):
            raise OSError('Media signature check failed')
        return body
    finally:
        conn.close()


def atomic_write(path, body):
    from operation import reserve
    reserve(ROOT, len(body))
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + '.' + secrets.token_hex(6) + '.part')
    try:
        with tmp.open('xb') as f:
            f.write(body)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def save_index():
    atomic_write(INDEX, json.dumps(VERIFIED, indent=2, sort_keys=True).encode('utf-8'))


def verified_body(target):
    record = VERIFIED.get(target)
    if not isinstance(record, dict):
        return None
    p = resource_path(target)
    if not p.is_file() or p.stat().st_size != record.get('bytes') or p.stat().st_size > MAX_VISUAL:
        return None
    body = p.read_bytes()
    if hashlib.sha256(body).hexdigest() != record.get('sha256') or not valid_media(body, p.suffix.lower()):
        return None
    return body


def preserve_visuals():
    logger.info('VISUAL | inventory=%d | original CDN only', len(VISUALS))
    if INDEX.is_file():
        try:
            old = json.loads(INDEX.read_text(encoding='utf-8'))
            if isinstance(old, dict):
                VERIFIED.update({k:v for k,v in old.items() if k in VISUALS})
        except (OSError, ValueError) as exc:
            logger.warning('VISUAL | integrity index unreadable | %s', exc)
    try:
        online = public_cdn()
    except OSError as exc:
        logger.warning('VISUAL | DNS failed | %s', exc)
        online = False
    logger.info('VISUAL | original CDN access=%s', 'public DNS' if online else 'unavailable/redirected; no downloads')
    counts = dict(downloaded=0, reused=0, missing=0)
    for i, (target, (folder, filename)) in enumerate(sorted(VISUALS.items()), 1):
        try:
            body = verified_body(target)
            if body is None:
                VERIFIED.pop(target, None)
                if not online:
                    counts['missing'] += 1
                    logger.info('VISUAL | %d/%d | MISSING | https://%s%s', i, len(VISUALS), CDN, target)
                    continue
                body = fetch_visual(target)
                atomic_write(resource_path(target), body)
                VERIFIED[target] = {'bytes': len(body), 'sha256': hashlib.sha256(body).hexdigest(), 'source': 'https://' + CDN + target, 'retrieved_utc': datetime.now(timezone.utc).isoformat()}
                save_index()
                action = 'downloaded'
            else:
                action = 'reused'
            counts[action] += 1
            logger.info('VISUAL | %d/%d | %s | https://%s%s | %d bytes | SHA256=%s', i, len(VISUALS), action.upper(), CDN, target, len(body), VERIFIED[target]['sha256'])
        except (OSError, ValueError, http.client.HTTPException) as exc:
            counts['missing'] += 1
            logger.warning('VISUAL | %d/%d | FAILED | https://%s%s | %s', i, len(VISUALS), CDN, target, exc)
    logger.info('VISUAL | SUMMARY | %s', ' | '.join(f'{k}={v}' for k,v in counts.items()))


FILES = ROOT / 'RazerFiles.txt'


COMPONENT_FILES = ROOT / 'RazerComponents.txt'


RECOVERY_FILES = RESOURCE_ROOT / 'resource_recovery_urls.txt'


PACKAGE_INDEX = RESOURCE_ROOT / 'package_integrity.json'


APP_HOST = 'apps.razer.com'


APP_LAUNCHER_REDIRECT = 'https://' + APP_HOST + '/app-launcher'


APP_LAUNCHER_ROOT = APP_LAUNCHER_REDIRECT + '/'


APP_LAUNCHER_LOCATION = 'http://' + APP_HOST + '/app-launcher/'


APP_LAUNCHER_SHA256 = '0596e6acb024c78685877fcba3b1d32a86d65e29220449e03caa8945a4a37875'


APP_LAUNCHER_FALLBACKS = {APP_LAUNCHER_ROOT + p for p in (
    'service-worker.js', 'manifest.json', 'favicon.ico',
    'static/js/main.aefccdf3.chunk.js', 'static/js/2.77df43ea.chunk.js')}


HUE_DLL = 'https://app-assets.razer.com/files/synapse/devices/769/philipshuev2_v2.0.18.0.dll'


PACKAGE_HOSTS = {CDN, 'cdn.razersynapse.com', 'app-assets.razer.com', APP_HOST}


APP_PAGES = {'/synapse/dashboard/', '/chroma-app/dashboard/', '/background-manager/',
             '/notification-manager/', '/systray/systrayv2/', '/release-notes/sophie-lite/v_1_8_0_0',
             '/alisha/', '/natalie/', '/app-launcher', '/systray'}


APP_STATIC = {'.js', '.mjs', '.css', '.png', '.jpg', '.jpeg', '.webp', '.svg', '.ico',
              '.woff', '.woff2', '.ttf', '.wasm', '.json', '.webmanifest', '.jws'}


APP_STATIC_ROOTS = {'/sophie/'}


APP_JSON_ROUTES = {'/chroma-app/dashboard/manifests'}


MANIFEST_ROOTS = ('chroma-app/dashboard', 'background-manager', 'synapse/dashboard', 'razer-app-resources/synapse/engine-manifests/preprod/engine')


MANIFEST_BASES = {root: root + '/manifests' for root in MANIFEST_ROOTS}


MANIFEST_BASES[MANIFEST_ROOTS[-1]] = 'synapse/dashboard/engine-manifests/preprod/engine/manifests'


MANIFEST_ROOTS += ('synapse/products/769/mw',)


MANIFEST_BASES['synapse/products/769/mw'] = 'synapse/products/769/mw/manifests'


MANIFEST_ROOTS += ('feedback', 'profile-migration', 'synapse/macro', 'synapse/products/170/mw', 'synapse/products/678/mw', 'synapse/profiles')


MANIFEST_BASES.update({root: root + '/manifests' for root in ('feedback', 'profile-migration', 'synapse/macro', 'synapse/products/170/mw', 'synapse/products/678/mw', 'synapse/profiles')})


TIMESTAMP_PATHS = {'/installer/', '/synapse/dashboard/AvailableDevices.json', '/synapse/dashboard/Windows10Devices.json', '/synapse/dashboard/Synapse2Devices.json', '/synapse/dashboard/XboxHeadsets.json', '/synapse/dashboard/XboxDevices.json', '/synapse/dashboard/inDevelopmentDevices.json'} | {'/' + root + '/installer-manifest.json' for root in MANIFEST_ROOTS if root != 'chroma-app/dashboard'}


APP_PAGES.add('/installer/')


MANIFEST_HASHES = {'alisha/installer-manifest.json': '10ee74f4ab2e320f715e5c3ebeb7283456e1dd62e5a31c68d89f0e1e8955afe4',
 'alisha/manifests/manifest-1.0.0.json': '412570a6ec93b402aeffd733799e3897a60319cd987a6f554c95a8af727f2e9c',
 'background-manager/installer-manifest.json': '3f43acc14512fd048f71ab79b2ae45f064e12cb14e64ee76643ef6e38db51eae',
 'background-manager/manifests/manifest-1.0.139.json': '74ff758237f01576662b460b59f0583bb979dbe207c74d5ef8dd0b5db121f0ed',
 'chroma-app/dashboard/installer-manifest.json': '4f49e41e1a2a9069ba91022c25a38ba2ae897d44d7e168a5f01109be848650dd',
 'chroma-app/dashboard/manifests/manifest-1.0.179.json': 'a12b45bdf5b863e1229d35b22dbd12aa5a503a93e4de3763a56dd601bf3c61a9',
 'chroma-app/dashboard/manifests/manifest-1.0.180.json': 'b67a24fa9a0092991209081d44a0494d7224c276ab0b2e983e564a87de168c2f',
 'feedback/installer-manifest.json': 'f1aa9542e4b6dade94e28998e7fff90930a2f7335550eb45ea4f09bf3ad7369c',
 'feedback/manifests/manifest-1.1.75.json': '412570a6ec93b402aeffd733799e3897a60319cd987a6f554c95a8af727f2e9c',
 'profile-migration/installer-manifest.json': '5d8b2236f298f2cac2d04db01409b779edec77a1a910a7dd901ed122dbb88d38',
 'profile-migration/manifests/manifest-1.0.0.json': '412570a6ec93b402aeffd733799e3897a60319cd987a6f554c95a8af727f2e9c',
 'razer-app-resources/synapse/engine-manifests/preprod/engine/installer-manifest.json': 'd792bc375c91535feac41f40a606a93a45ab6a0f8758eb1f95ad2eaf507b847a',
 'synapse/alexa/installer-manifest.json': '6e6c6a3ff0aea7f12da8c8a351d78d9547ca24955c8169c8c00ec857f6cebb01',
 'synapse/alexa/manifests/manifest-1.0.0.json': '412570a6ec93b402aeffd733799e3897a60319cd987a6f554c95a8af727f2e9c',
 'synapse/dashboard/installer-manifest.json': 'b5dde260d8c5634c4e8ee363162f60255e2eda3c9cb6374526f4f4299111e0d5',
 'synapse/macro/installer-manifest.json': '2854ffebe30892366bcee5f4899bde9a3cd12c9d891a3d7833f7fcddce49324a',
 'synapse/macro/manifests/manifest-1.0.0.json': '7a3cc4e879e60632223c7a9608ec8073d206e9b638b7556592ccacde516af583',
 'synapse/products/170/mw/installer-manifest.json': 'fcd5c503f8664caaaef36b7f19f790dc0f86cb5e14a92605e381521bd7b2ff7a',
 'synapse/products/170/mw/manifests/manifest-1.0.0.json': 'a1b65c683529116011ab252855f43a9e4eb8e35f1ba2136c96ac43d84c704b4f',
 'synapse/products/678/mw/installer-manifest.json': 'b834e249284229595b4064cef38dc2bef8bfea0180a3e18b7ea93d009513c171',
 'synapse/products/678/mw/manifests/manifest-1.0.0.json': '600c8c75ee7b4238e0a50baab139d4d818a823b36a82fe0587ad15c1260f13ad',
 'synapse/products/678/mw/manifests/manifest-1.0.1.json': '7260b2c583e06b5d4292852959bb7b8d657549d2d31d08f82ba89cebc680bdfb',
 'synapse/products/769/mw/installer-manifest.json': 'beb2fe668f505e5c54dda710e69d69b93210c70df39dd113726df3de1a382aaf',
 'synapse/products/769/mw/manifests/manifest-1.0.10.json': '74ca380798508507dad1c4cbf297b6acac261077204c8fc4a7b26371714287cf',
 'synapse/profiles/installer-manifest.json': '13cebf7bd323640cd0ba861352382c8a0b9d80a3465022ec131b9a3db9ba58a1',
 'synapse/profiles/manifests/manifest-1.0.0.json': '4780a0a9d617897bf4cafb50130e996101f6d00d72d921fee43da298cbd9f597'}


MANIFEST_ROOTS += ('synapse/alexa',)


MANIFEST_BASES['synapse/alexa'] = 'synapse/alexa/manifests'


MANIFEST_ROOTS += ('alisha',)


MANIFEST_BASES['alisha'] = 'alisha/manifests'


MANIFEST_URLS = {'https://' + APP_HOST + '/' + p for p in MANIFEST_HASHES}


MANIFEST_ARCHIVE = RESOURCE_ROOT / 'manifest_snapshots'


APP_SIGNED_FLAGS_PATH = '/ff/appengine-prod-flags.jws'


SIGNED_FLAGS_URL = 'https://' + APP_HOST + APP_SIGNED_FLAGS_PATH


APP_ROOT_FILES = {'/favicon.ico', '/installer/sw.js', APP_SIGNED_FLAGS_PATH}


APP_KNOWN_PATHS = APP_PAGES | {'/synapse/dashboard/service-worker.js',
    '/chroma-app/dashboard/service-worker.js', '/background-manager/sw.js',
    '/notification-manager/service-worker.js', '/systray/systrayv2/service-worker.js',
    '/sophie/service-worker.js', '/sophie/favicon.ico', '/sophie/manifest.json'} | APP_ROOT_FILES | APP_JSON_ROUTES | {'/chroma-app/dashboard/installer-manifest.json'}


APP_KNOWN_URLS = {'https://' + APP_HOST + p for p in APP_KNOWN_PATHS} | {
    'https://apps.razer.com/synapse/dashboard/?autoStart=1&forceHidden=1',
    'https://apps.razer.com/chroma-app/dashboard/?autoStart=1&forceHidden=1'}


APP_MIME = {'.js': {'application/javascript', 'text/javascript', 'application/x-javascript'},
            '.mjs': {'application/javascript', 'text/javascript'}, '.css': {'text/css'},
            '.png': {'image/png'}, '.jpg': {'image/jpeg'}, '.jpeg': {'image/jpeg'},
            '.webp': {'image/webp'}, '.svg': {'image/svg+xml'},
            '.ico': {'image/x-icon', 'image/vnd.microsoft.icon', 'image/ico'},
            '.woff': {'font/woff', 'application/font-woff', 'application/octet-stream', 'application/x-font-woff'},
            '.woff2': {'font/woff2', 'application/octet-stream', 'binary/octet-stream'},
            '.ttf': {'font/ttf', 'application/x-font-ttf', 'application/octet-stream'},
            '.wasm': {'application/wasm'},
            '.json': {'application/json', 'application/manifest+json'},
            '.webmanifest': {'application/manifest+json', 'application/json'},
            '.jws': {'application/jose', 'application/octet-stream', 'text/plain'}}


APP_MAX = 64 * 1024 * 1024


STATIC_KNOWN = {'https://apps.razer.com/background-manager/': ('69f7f851d0a568c007cf6867d4e54fc4e58ea443499f821e0adf98bf070af76c', 7043, {'Content-Type': 'text/html', 'ETag': '"791cead2d8137df8a5c7d77d2a309dce"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:07 GMT'}), 'https://apps.razer.com/background-manager/manifest.json': ('c75b90a19dec6becf7fd79bddfebe001e9b619a3b3784f94e22710c801754727', 18439, {'Content-Type': 'application/json', 'ETag': '"3af1e7846171e82dba7b231472aae54e"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:07 GMT'}), 'https://apps.razer.com/background-manager/sw.js': ('09aeb54ee3f2921eba6fe7fab71c975132c0f7144747623740e49de573cb9a30', 20799, {'Content-Type': 'text/javascript', 'ETag': '"271bf6beea4051b4c7109006e4aaad90"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:07 GMT'}), 'https://apps.razer.com/chroma-app/dashboard/icon.svg': ('412a6adac025ea98107d9372864cfe54e79a802e4ac2e22521643b4d98b79098', 2171, {'Content-Type': 'image/svg+xml', 'ETag': '"c0f38fde6065dfda5a72eb664bc1fb17"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:08 GMT'}), 'https://apps.razer.com/chroma-app/dashboard/': ('0079692b6d61bcf8d32d734ab2ff7511c2fd892872a5906bb53655edf73a4e27', 3999, {'Content-Type': 'text/html', 'ETag': '"38d4b210d55a1d3851a83a348fdc0bda"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:08 GMT'}), 'https://apps.razer.com/chroma-app/dashboard/manifest.json': ('4480ff600b3d7519c5a37bdb565c61cc59d7a620637b0f684fd325b4bbaf9ccb', 10757, {'Content-Type': 'application/json', 'ETag': '"c6e592b9e37ef1780b35be9f9dfcf281"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:08 GMT'}), 'https://apps.razer.com/chroma-app/dashboard/service-worker.js': ('feec224db7c4a6f053b8beaf38efceefb4cbafe06263d0f109c41f2a40d415d5', 81174, {'Content-Type': 'text/javascript', 'ETag': '"0eb82cbee923640b222933ae92f9c172"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:09 GMT'}), 'https://apps.razer.com/chroma-app/dashboard/static/js/main.209fb319.js': ('1b37a8d14eeffc4ee7593623bd26ea703e08974f53143f2fb1b69a4ad263b4b9', 575300, {'Content-Type': 'text/javascript', 'ETag': '"6f23b7bc20a7eea1c183e54f428f2708"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:09 GMT'}), 'https://apps.razer.com/chroma-app/dashboard/static/media/audio-to-haptics.7f747527.svg': ('beb6c6d4364b1798e491036a5004ae6c35942e19d93af92d5847298018f88861', 5565, {'Content-Type': 'image/svg+xml', 'ETag': '"0a3d7795e68e5c2eef6ddaef7a20c680"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:09 GMT'}), 'https://apps.razer.com/installer/sw.js': ('abb91b9082c912520aa6acdb6c4c9763b0623a1a5eb93cd61c2e95c630a83b55', 18654, {'Content-Type': 'text/javascript', 'ETag': '"e0f23a41e87d27f1133990420e3a5f53"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:16 GMT'}), 'https://apps.razer.com/notification-manager/': ('3188246e5888966e15c03315d4729f94adffe5d6ad352885f9990739f77d2e52', 4043, {'Content-Type': 'text/html', 'ETag': '"518e002ad248dcd7782f749c060d5889"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:16 GMT'}), 'https://apps.razer.com/notification-manager/manifest.json': ('759a10d147ce3e6e7088f3f2bed4f1cd171641900700a9d62ebc773a12f40c13', 980, {'Content-Type': 'application/json', 'ETag': '"da3d70e1db64d016917fd4857298edfe"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:16 GMT'}), 'https://apps.razer.com/notification-manager/service-worker.js': ('b90bbd4fdddedc236c425b13a435329a2d53e88007d8b344ab91ddad7fc08b6f', 31067, {'Content-Type': 'text/javascript', 'ETag': '"b5983acc9fe3fd624b71fa8bd118f0ff"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:16 GMT'}), 'https://apps.razer.com/synapse/assets/html/sw-manager.html': ('ea27e54b8b9728fb81a6d4acbd20db9ae0e919940362475eec95f3e7881acfa7', 9551, {'Content-Type': 'text/html', 'ETag': '"38425baafca75366762c13aa41a1e6f0"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/favicon/BROADCASTER_STREAM_CONTROLLER.svg': ('0a611da67659989e25f004cb64a8207e0ac449e7af6ec2e6cac2c45b1b78bd2a', 849, {'Content-Type': 'image/svg+xml', 'ETag': '"de4e1d7939426e691e4a717f1dd3a249"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/favicon/CASE.svg': ('10aa38e181fc04be4310217e3cb66f7be0f97034bfe50c3eccaa695c0589d794', 668, {'Content-Type': 'image/svg+xml', 'ETag': '"c3d0acb93335e560dfa9650da74dedb6"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/favicon/CHAIR.svg': ('05de6fc870aa84617194700e8c1481f41be80783fc76357fb103b24eab58b645', 1974, {'Content-Type': 'image/svg+xml', 'ETag': '"1e144dd2676b571a04baf4794e5e695d"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/favicon/EGPU.svg': ('6745bda0beac43941e7db779fa6ff54a254c08050d1f70805b41268477ee48a6', 624, {'Content-Type': 'image/svg+xml', 'ETag': '"5385cc84019c1f490540711fe910f286"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/favicon/GAMEPAD.svg': ('30e5ae82c08a102cbfe4f67aa8bb4eba2b866c5678e1527d277e8af9392c100c', 1228, {'Content-Type': 'image/svg+xml', 'ETag': '"e1d447ce1f56269ea4360bc14a236aa3"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/favicon/HUE.svg': ('84c8be4d3b5f95e80bfb5ad49b0caa322ada2ed6a1711a4a59f010e65ac69bb3', 6155, {'Content-Type': 'image/svg+xml', 'ETag': '"5a48a5da7c10c950570385a0599c6721"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/favicon/IOT.svg': ('73246b762e36d592a6e3e7c09e811e910299322d21115df6fda8b33be05308aa', 727, {'Content-Type': 'image/svg+xml', 'ETag': '"5d503170247a1fbd2aaab900225208b1"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/favicon/IOT_BULB.svg': ('2761ba0b1c30d94974c06be5bbca1ffc6e1a399f5aed77e83c9d69108a088652', 758, {'Content-Type': 'image/svg+xml', 'ETag': '"ad8c5402f5841906efcc7813f2035bac"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/favicon/IOT_KEY_LIGHT.svg': ('8d990cac4849532dd081f9161e371714805495403e43867bd0f5a6fafe65f8b9', 721, {'Content-Type': 'image/svg+xml', 'ETag': '"bf5f13e07b51eb8b805be879fa06afc5"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/favicon/IOT_KEY_LIGHT_CHROMA.svg': ('73246b762e36d592a6e3e7c09e811e910299322d21115df6fda8b33be05308aa', 727, {'Content-Type': 'image/svg+xml', 'ETag': '"5d503170247a1fbd2aaab900225208b1"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/favicon/IOT_LAMP.svg': ('73246b762e36d592a6e3e7c09e811e910299322d21115df6fda8b33be05308aa', 727, {'Content-Type': 'image/svg+xml', 'ETag': '"5d503170247a1fbd2aaab900225208b1"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/favicon/IOT_STRIP.svg': ('296986b8d56f0e417447a0cc7037e4fad4d28efa3b2fe395aa60942155afea42', 1775, {'Content-Type': 'image/svg+xml', 'ETag': '"3bbcf4c5ca48e070f9d305a4ba1e6556"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/favicon/KEYBOARD.svg': ('a5c665f592beae2b7cab277af9c1ffc01784f2240497425d2d33841541e51811', 437, {'Content-Type': 'image/svg+xml', 'ETag': '"6b5905b6b4286d086ce57874b5127ef3"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/favicon/KEYPAD.svg': ('c160b5db5ab8da04d499057ef03bfbb446c09a8f1afab020612e06a5f097fdfd', 1606, {'Content-Type': 'image/svg+xml', 'ETag': '"bc6e281b6145ee17c2964cd50da1969c"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/favicon/MONITOR.svg': ('b69623b62f361fdca53fbb502c30956f63d5e97de0ccf405705f77c176fdf2b0', 336, {'Content-Type': 'image/svg+xml', 'ETag': '"3b815aa070c6447964a96b3be467789e"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/favicon/MOUSE.svg': ('7abd0c47857cd07599ad3ac1dd4da90421b72b051278f71bd4aa266d69b28580', 979, {'Content-Type': 'image/svg+xml', 'ETag': '"883f9809a60cca176c163e0724ca27e6"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/favicon/MOUSEMAT.svg': ('4964b84ba366eeb1db4239787d9bdb1776bbee391077b633adb494dd7510c86e', 264, {'Content-Type': 'image/svg+xml', 'ETag': '"adf0482697aa677a5359f5e74dd5ee16"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/favicon/MOUSEPLUSMAT.svg': ('e23b2207c8cc77a8132f6b2e24cc02a494f2982efbd9ea91d38e818399415a02', 920, {'Content-Type': 'image/svg+xml', 'ETag': '"2a2bd7279294126d60d396f55895ff01"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/favicon/SYSTEM.svg': ('37f29c0d98e1e6855cd1f4102caea2c9be784a03421eab6538a6be74a352f08f', 239, {'Content-Type': 'image/svg+xml', 'ETag': '"cbe89c5047584cd7b7ab8fff3dfdadfe"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/favicon/SYSTEM_MAINBOARD.svg': ('59b4e86fd4936b8f663ac463116b95f506a48edb05b7ec3ba1fcbb9d55a8e417', 465, {'Content-Type': 'image/svg+xml', 'ETag': '"7a3996ff2485c9204d69b0646a39eb7e"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/icon_close.svg': ('5410da944d7e5e938c18ff7dcde294a6a6c15fd8237e62b8f666fb4410730189', 510, {'Content-Type': 'image/svg+xml', 'ETag': '"bf1fdcf82a675417de7fa3f98e29494b"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/imgs/qr-code.svg': ('a56b3416045fef52c6a543e128014306a67d423233051e51bb143d20f3e6e9cb', 9845, {'Content-Type': 'image/svg+xml', 'ETag': '"00d8b829645f4f7cd1b2a00cc719fc1d"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/js/keyboard-nav/rz-accessibility.min.js': ('8d66fff386e82624150a31dc019fc7a3fd69c16ac453a6efec6ff59c49e85da4', 30281, {'Content-Type': 'text/javascript', 'ETag': '"9650244fa2d454315561de58f4b8c8ba"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/js/manifest.js': ('814eed4d2bf8c875d2921eada08268ec5ed51e45d5f768585d409b7147b17a83', 12168, {'Content-Type': 'text/javascript', 'ETag': '"3c92ed3ab6555902a601bf8fa1497529"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/js/sw-manager.js': ('29722eed41f0b5ff92d6a5a43aa905c320423bb48d1f9665e2de32ebfded706b', 13595, {'Content-Type': 'text/javascript', 'ETag': '"5aebdbc5ca55897029df4890d6fafa25"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/assets/src/version.js': ('08efb13301c1f72788d2192136326d1195aff55def35bc67f2b5406dbee0c033', 85, {'Content-Type': 'text/javascript', 'ETag': '"c2411cd83ca89cf0b283086929f6e414"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:28 GMT'}), 'https://apps.razer.com/synapse/dashboard/favicon.svg': ('76acb76f772f2696512943817219b912b3246c95a636876fe44dee835f711e14', 880, {'Content-Type': 'image/svg+xml', 'ETag': '"94ab882339447c137f3c5c03f5eca2d8"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:34 GMT'}), 'https://apps.razer.com/synapse/dashboard/': ('ec1046077ceb96c930be1d8c91a9c80da6d6cd01c62f167bf296583fb0270251', 4891, {'Content-Type': 'text/html', 'ETag': '"4660c6169f5257019d78b35d403a2423"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:34 GMT'}), 'https://apps.razer.com/synapse/dashboard/manifest.json': ('1c176516ebc252493eb97f402ef6bdd9cfdac335ca2bca8a3a7531566d4e9927', 2673, {'Content-Type': 'application/json', 'ETag': '"dc6643c14d3f246f2e585be1735bcd26"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:34 GMT'}), 'https://apps.razer.com/synapse/dashboard/service-worker.js': ('e0b9aa736b8206861b882ac80350f1a2eacd37cd96f4b56a52c2e3d0bbe3070b', 71733, {'Content-Type': 'text/javascript', 'ETag': '"7adb31e6345ce4e254a703362bef8d47"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:34 GMT'}), 'https://apps.razer.com/synapse/dashboard/static/js/main.2d6ea509.js': ('203f10b74f612bf481f3a3d36ab4232fcc6bd639d67fbbd63f3e98af0c62adc8', 221828, {'Content-Type': 'text/javascript', 'ETag': '"469e1be44eb761b99b5db7d711a20dae"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:34 GMT'}), 'https://apps.razer.com/synapse/products/1313/mw/sw.html': ('a4a94cb149ccc6c8ff861437d548b4ed4ab71e6691c829d767aebacb324fe5b5', 692, {'Content-Type': 'text/html', 'ETag': '"aab7a473837a3419f1abefcd7fd91b25"', 'Last-Modified': 'Mon, 30 Nov 2026 09:12:27 GMT'}), 'https://apps.razer.com/systray/systrayv2/': ('ebbe6b6aa6ae0ac5fe7234d1ef6e860f62693ec5d7669932268b388f74d4d3ad', 4019, {'Content-Type': 'text/html', 'ETag': '"4ead752626b0dd0edbff79e4fe6fdbea"', 'Last-Modified': 'Mon, 30 Nov 2026 09:30:04 GMT'}), 'https://apps.razer.com/systray/systrayv2/manifest.json': ('c7f7ba91f10fc19a81d0bbf3ade439e46cb25f5ad53b0241211a32390a62bd23', 1499, {'Content-Type': 'application/json', 'ETag': '"9aae7cacdcd9b9e756d70330a9afebdf"', 'Last-Modified': 'Mon, 30 Nov 2026 09:30:05 GMT'}), 'https://apps.razer.com/systray/systrayv2/service-worker.js': ('e005987a577538af0c27d722794c71de109e1d224ff2fad235b576893253dfbb', 32944, {'Content-Type': 'text/javascript', 'ETag': '"2582437b3b47819aeed6580b0380ff26"', 'Last-Modified': 'Mon, 30 Nov 2026 09:30:04 GMT'}), 'https://apps.razer.com/systray/systrayv2/static/css/main.1665f0a2.css': ('80da6f78c2b4a93ca3d0db69f3ee0dbbdcbfd9e05490b7e4fec2f48040944e71', 5133, {'Content-Type': 'text/css', 'ETag': '"42d269cf1a35d9df1b367ddca90bb546"', 'Last-Modified': 'Mon, 30 Nov 2026 09:30:04 GMT'}), 'https://apps.razer.com/systray/systrayv2/static/js/main.a19b6d43.js': ('d17bcd51906314a5ee4efffd5e1a90b1fa1afedf1d2cdfa4655a93b5034f04ff', 67426, {'Content-Type': 'text/javascript', 'ETag': '"4518086e1a71eae98209e1e7169021f6"', 'Last-Modified': 'Mon, 30 Nov 2026 09:30:04 GMT'}), 'https://cdn.razersynapse.com/synapse/banner/manifest.json': ('4ce44353efa901cc5ad620803019637e71bb3d529647b02211017b589decc469', 129, {'Content-Type': 'application/json'}), 'https://cdn.razersynapse.com/1743048098j2qdKixPphase4_9_5.json': ('62a28805c8d04eea6d6d671337f8cf0e6fe18914ac6215a24be36fa2708ba6ca', 8706, {'Content-Type': 'application/json'})}


STATIC_SEEDS = set(['https://apps.razer.com/background-manager/assets/RzLDService-973973cd.js', 'https://apps.razer.com/background-manager/assets/anne-common-53d74d9b.js', 'https://apps.razer.com/background-manager/assets/deviceCommandEnum-a841cb5c.js', 'https://apps.razer.com/background-manager/assets/index-42d42381.js', 'https://apps.razer.com/background-manager/assets/otfm-3465588a.js', 'https://apps.razer.com/background-manager/assets/pkijs-03dc5783.js', 'https://apps.razer.com/background-manager/assets/razer-anne-utilities-64bccbee.js', 'https://apps.razer.com/background-manager/assets/razer-app-92dcf5aa.js', 'https://apps.razer.com/background-manager/assets/razer-recommendation-engine-8c40d2cc.js', 'https://apps.razer.com/background-manager/assets/remote-sync-integration-0d663e4c.js', 'https://apps.razer.com/background-manager/assets/rz-loupedeck-services-2eba1773.js', 'https://apps.razer.com/background-manager/assets/rzDevice25ChromaEffect-e9891478.js', 'https://apps.razer.com/background-manager/assets/rzDevice25DualLinkKeyboard-09209bd7.js', 'https://apps.razer.com/background-manager/assets/rzDevice25DualLinkMouse-703517e1.js', 'https://apps.razer.com/background-manager/assets/rzDevice25LegacyHardwareEffect-dbfd4dca.js', 'https://apps.razer.com/background-manager/assets/rzDevice25MikaWirelessKeyboard-2bbf6c9c.js', 'https://apps.razer.com/background-manager/assets/rzDevice25Oled-1d8a14c5.js', 'https://apps.razer.com/background-manager/assets/rzDevice25WirelessKeyboard-f9cd25f5.js', 'https://apps.razer.com/background-manager/assets/rzDevice30-050154c0.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsAudioAprilParser-97c21b5f.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsAudioAvneraParser-67428eec.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsAudioBillieT1Parser-740b0ed0.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsAudioMixerParser-fca866f9.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsAudioMxicMabelT1Parser-27ac5c1a.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsAudioMxicMabelT1_ecrParser-b9dee335.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsAudioMxicParser-191cd9b1.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsAudioNXPParser-e1bf39b1.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsAudioOdessaT2WirelessParser-1d0f306a.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsAudioValkyrieParser-61b7d225.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsEnumController-c30143a1.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsKateT2Parser-7f625d99.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsNommoV2Parser-83dc8039.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsPWMPCFanParser-aefc8df7.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsProtocol25Controller8kParser-8d2891c5.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsProtocol25ControllerParser-2103c9dd.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsProtocol25EstherParser-8406621e.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsProtocol25GlitterParser-589d6857.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsProtocol25KeypadParser-29c0d5a6.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsProtocol25OledParser-287294d9.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsProtocol25PSArcadeControllerParser-c5bc106b.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsProtocol25Parser-48370a46.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsProtocol25PlayStationControllerParser-d878001e.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsProtocol30OledParser-b00e949e.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsProtocol30Parser-2e637c36.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsProtocol40Parser-ccb593e8.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsProtocol40ParserEarbuds-bfdf5238.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsProtocolElsaParser-0805a35d.js', 'https://apps.razer.com/background-manager/assets/rzHardwareEventsProtocolLaylaParser-c04c0f08.js', 'https://apps.razer.com/background-manager/assets/sentry-63434dec.js', 'https://apps.razer.com/background-manager/assets/usbUsageEnum-c5e4af0c.js', 'https://apps.razer.com/background-manager/assets/vendor-43e980ab.js', 'https://apps.razer.com/background-manager/assets/xstate-f3786d7a.js', 'https://apps.razer.com/background-manager/favicon.svg', 'https://apps.razer.com/background-manager/manifest.webmanifest', 'https://apps.razer.com/background-manager/service-worker-message.js', 'https://apps.razer.com/background-manager/sw.html', 'https://apps.razer.com/chroma-app/dashboard/icon.ico', 'https://apps.razer.com/chroma-app/dashboard/icon_beta.svg', 'https://apps.razer.com/chroma-app/dashboard/static/css/1287.bb39e6cf.chunk.css', 'https://apps.razer.com/chroma-app/dashboard/static/css/2324.6af68d3e.chunk.css', 'https://apps.razer.com/chroma-app/dashboard/static/css/332.3d62c27c.chunk.css', 'https://apps.razer.com/chroma-app/dashboard/static/css/4461.9e6cbfc9.chunk.css', 'https://apps.razer.com/chroma-app/dashboard/static/css/461.a94a2264.chunk.css', 'https://apps.razer.com/chroma-app/dashboard/static/css/6570.f4fbfe88.chunk.css', 'https://apps.razer.com/chroma-app/dashboard/static/js/1121.3da1cb98.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/1287.716d0d89.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/134.d89f0716.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/1642.f8cd01ae.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/1655.9a43bf85.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/1971.870a284c.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/2324.16642738.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/2523.5ca6b09f.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/2797.b5d66718.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/3189.23fc1455.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/3241.ce0cebb0.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/3241.ce0cebb0.chunk.js.LICENSE.txt', 'https://apps.razer.com/chroma-app/dashboard/static/js/332.fac8b454.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/3497.71b93c2f.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/3828.c5e5de76.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/3874.dab37fe3.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/3875.d3d00ef5.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/3967.5fdcc326.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/4461.ddfc188c.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/4520.58bd68b4.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/461.04668c20.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/497.807acca8.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/5101.cd92dd26.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/5239.4cabcf43.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/5314.39e761a9.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/5408.9724503c.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/5424.22cc6ab6.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/582.f9c182ef.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/644.d448eaed.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/6570.012c8b73.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/6853.7cb72744.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/7036.44e5ad03.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/7151.b540abcf.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/7248.9211f4f8.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/7315.8a4a9a31.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/7714.a3038172.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/7714.a3038172.chunk.js.LICENSE.txt', 'https://apps.razer.com/chroma-app/dashboard/static/js/7844.ed5f0b2f.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/8442.f196e101.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/8818.e69c4859.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/9689.3044a76d.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/994.f229f172.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/AppFolderInstallationChecker.dc5c5c13.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/DynamicSensitivityTutorialIcon.f82e5d28.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/DynamicSensitivityTutorialPopup.28a21c87.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/main.209fb319.js.LICENSE.txt', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsAudioAprilParser.8e1fccec.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsAudioAvneraParser.22ceec92.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsAudioBillieT1Parser.171a026c.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsAudioMixerParser.bec5e9e3.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsAudioMxicMabelT1Parser.98cf5c64.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsAudioMxicMabelT1_ecrParser.d75463d9.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsAudioMxicParser.ab11c378.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsAudioNXPParser.14df8bb3.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsAudioOdessaT2WirelessParser.cd37337f.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsAudioValkyrieParser.e9ac6c7b.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsKateT2Parser.629027c4.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsNommoV2Parser.b8584dbc.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsPWMPCFanParser.fa1366de.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsProtocol25Controller8kParser.96f4c638.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsProtocol25ControllerNotificationParser.91abacde.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsProtocol25ControllerParser.5afaed68.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsProtocol25EstherParser.6a00b1ad.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsProtocol25GlitterParser.62481a9b.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsProtocol25KeypadParser.aeb8e1d0.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsProtocol25OledParser.7efd49f3.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsProtocol25PSArcadeControllerParser.e97815cb.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsProtocol25Parser.e24adceb.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsProtocol25PlayStationControllerParser.90b8b0e1.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsProtocol30OledParser.689e6a68.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsProtocol30Parser.429e5ef4.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsProtocol40Parser.14ecd5bc.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsProtocol40ParserEarbuds.36da00d9.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsProtocol40ParserHeadset.cee8308b.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsProtocolElsaParser.571d4358.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/rzHardwareEventsProtocolLaylaParser.4761996a.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/trans-de.1632c99e.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/trans-en.6c60eae3.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/trans-es.f9b8b49f.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/trans-fr.49cf8f1f.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/trans-ja.12aaeaf1.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/trans-kr.13222a57.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/trans-pt-BR.b1530550.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/trans-ru.fedd7948.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/trans-zh-CN.1dc9ec90.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/js/trans-zh-TW.c7962419.chunk.js', 'https://apps.razer.com/chroma-app/dashboard/static/media/Icon-Rectangle.f700793d.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/Icon-SensaHD.e78764e4.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/Placeholder-Audio.9bfd178b.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/Placeholder-Games.2a3e6638.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/active-tick.72ce3720.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/ai-launcher.5b68ac10.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/ai-services.b1f007f7.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/alexa.b9b62050.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/animated_startup_dotted_scaling.d5d9ac9c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/audio-to-haptics-disabled.a9a75cdd.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/audio-visualizer.c90bd766.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/background_glow.43f70cb2.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/big_synapse_4.69474e71.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/blue.c01cdc30.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/busy-btn-white.453a134e.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/busy-btn.55268688.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/card_icon.43e3a930.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/chat-more.97b564e1.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/chroma_studio.55db6875.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/chroma_sync_v3_static.bdf2ceeb.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/chroma_visualizer.b548878e.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/circle.90ad9590.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/clipper_audio_to_haptics.36eff11f.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/clipper_full_experience.ab481c43.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/clipper_sensa_hd_games.a3a7e563.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/clockwise-gray.8b2c0b15.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/clockwise.eca45a25.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/close-btn.e5e7631c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/close-hovered-btn.e0060b37.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/close-red.ac5bd6f2.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/close-white.58893552.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/close_button.5144c49d.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/close_icon_tutorial.7ec2b4df.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/cloud-circle-gray.fe220500.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/cloud-yellow.3957bb55.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/color_picker.b2c4481d.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/color_picker_hover.c1c1c043.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/common-windows-11.d477cadb.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/computer-circle-gray.262fc6ea.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/controller_icon.18ddf9a7.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/counter-clockwise-gray.a5d7275a.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/counter-clockwise.93ff0031.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/cyan.02647853.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_breathing_green.1aafb08b.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_breathing_green_animated.d5edd951.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_breathing_green_gray.0450fd38.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_chromaapps.3b5c3715.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_chromaapps_gray.4fb0dee5.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_chromastudio.1fd915b5.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_chromastudio_gray.011999bc.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_fire.c1f6de61.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_fire_animated.bd05b761.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_fire_gray.9947eee1.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_spectrumcycling.0d6db5ed.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_spectrumcycling_animated.d84eaab4.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_spectrumcycling_gray.b62441c1.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_starlight.370ba9e2.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_starlight_animated.e002b474.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_starlight_gray.0cdcfd3e.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_static_green.4084d29c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_static_green_gray.e05bed8d.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_wave.1f05d226.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_wave_animated.d11bfcd9.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_wave_gray.9d18952a.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_wheel.6bc8ad9d.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_wheel_animated.e852536b.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dashboard_wheel_gray.a288590c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/default_icon.fca7682e.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/dial-mapping.36cf0d1f.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/disable_palette.03c60895.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/discover-more-razer-apps-2x.2f6a6bb1.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/double-press.4e4a3975.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dual_sense_controller_icon.83c03a81.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dual_sense_headphone_icon.211a3905.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/dynamic_key_stroke_icon.c4bd98bb.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/eq_reset.e0c3c09c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/eq_reset_active.37c570d3.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/eq_reset_hover.186df33c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/exclamation-circle-gray.73839f52.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/fast.43db44c4.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/flagged-development.f72fa3c2.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/flagged-stolen.ae7e0883.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/game-more.423a334f.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/green.9abd2946.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/guest.00470cfc.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/hover-audio-visualizer.83b60c60.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/hover-mood-analyser.24d3e620.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/hover-razer-resonance.3f118304.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/hover-screen-sync.e0058eb3.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon-audio-haptics.206ad13f.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon-multidevicepairing2.af8657a6.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon-multideviceparing.9f560b69.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_a2h_profile_balanced.59b0cb02.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_a2h_profile_controlled.ba5904af.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_a2h_profile_custom.26ae792b.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_a2h_profile_disabled.a43f5919.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_a2h_profile_dynamic.a939aeb6.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_actuation_point.bbadbed4.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_add.c95a8d74.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_add.green.db605256.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_add_w.0fc3f789.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_addnotgrey.f73db7b6.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_addon_error.5a00577f.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_app.b648a5e5.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_arrow_left_thin.e6d37c55.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_arrow_right_thin.bef8ca32.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_audio_3.b1be5331.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_audio_enhancement_thx.e501de27.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_audio_profile_custom.bf7f9b0f.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_audio_profile_default.1cc654a4.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_audio_profile_esports.e9d29253.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_audio_profile_game.29dccb25.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_audio_profile_mic_boost.04a476a1.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_audio_profile_movie.ab5bcd10.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_audio_profile_music.63287106.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_audio_profile_new_default.b985e049.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_audio_visualize_off.6c7d6ccd.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_audio_visualize_on.69faaa5b.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_back_arrow.b39e4841.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_battery_0.d600fc0a.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_battery_10.5a0a21e9.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_battery_100.b00b88f9.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_battery_20.5573858b.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_battery_30.2ea266e0.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_battery_40.425e62c7.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_battery_50.b36451e7.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_battery_60.ca9e0c58.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_battery_70.73ff3b3b.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_battery_80.cabac91c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_battery_90.f59d2a3d.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_battery_charging.99e70522.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_battery_charging_100.d01170a4.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_battery_disconnected.e5f74ae3.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_battery_error.44052666.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_battery_graph.5140e4be.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_battery_paused.087ee1a5.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_camera.0eefa3e2.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_camera.green.97c86790.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_charactermap.025aae0b.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_charactermap_active.3c3d7fb3.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_chroma_ambient.27d12c04.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_chroma_audiometer.8b47119b.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_chroma_breathing.c19570e9.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_chroma_fire.e4dfbecd.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_chroma_mixedvalues.526231cc.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_chroma_radiate.f843b68c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_chroma_reactive.ae773c70.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_chroma_ripple.1509b089.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_chroma_spectrum.6c177bba.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_chroma_starlight.ea25cbd5.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_chroma_static.e7797153.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_chroma_studio_profile.b21bc799.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_chroma_tidal.456f1202.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_chroma_wave.d6318aab.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_chroma_wheel.f638b9ec.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_chromaapps_apps.deedf28a.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_chromaapps_games.f96fda10.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_chromaapps_profiles.7ecd0ae5.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_close.130e45fb.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_close.4f578909.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_close.55fe41f1.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_close_enclosed.6056b667.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_close_enclosed_a.83aff4bb.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_close_white.8ab462b8.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_closepanel.86903958.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_cone.7bf8041f.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_app_specific.ff929e45.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_app_specific_a.3502648e.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_audio_function.36f4e93d.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_audio_function_a.5e839cd7.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_brightness.7a95c958.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_brightness_a.570b75be.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_brightness_global.755a1ebf.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_brightness_global_a.dadb5e34.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_controller.6037bdf8.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_controller_a.b8c514ca.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_default.46d77571.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_default_a.0946ac79.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_disable.52df003a.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_disable_a.6b71a2b4.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_hypershift.6c83f48a.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_hypershift_a.33a591f6.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_interdevice.9b1fc6e9.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_interdevice_a.87c34f05.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_joystick.f5f05356.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_joystick_a.76f1ea9f.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_keyboard.08cddd8c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_keyboard_a.7051c99b.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_keymap.cb5ba1f0.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_keymap_a.e27c970d.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_launch.3b800ccf.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_launch_a.52c03b9d.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_macro.243cd8e5.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_macro_a.27e913c3.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_mouse.d7500793.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_mouse_a.e80d52da.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_mouse_scrolling.fd95e298.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_mouse_scrolling_a.c975098f.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_mouse_sensitivity.cd4e347f.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_mouse_sensitivity_a.7f79e597.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_multidial.50aa8a22.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_multidial_a.aff8cb37.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_multidial_white.c56d5b56.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_multimedia.800d8c90.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_multimedia_a.b2da1c02.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_perfect180.53ef2a6c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_perfect180_a.9b62bbd2.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_switch_device_profile.88b9f2aa.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_switch_device_profile_a.942d360a.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_text.3259fd59.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_text_a.a7d11e49.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_windows_shortcut.580f7d02.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_config_windows_shortcut_a.3751588d.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_connected.0e3835a8.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_device_brightness_0_off.82a4eccc.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_device_brightness_100.0ab35951.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_device_brightness_33.7c1d4b23.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_device_brightness_66.0d44129b.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_device_hapticIntensity_high.1b7d3f7c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_device_hapticIntensity_low.7268f948.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_device_hapticIntensity_medium.7662367e.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_device_hapticIntensity_off.498f86f2.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_device_off.0a0b5f8a.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_device_power_state_off.6b8c9694.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_device_sensaSource_audio.cc168b4e.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_device_sensaSource_hd_game.449f8bac.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_direction_ccw.e34b12f6.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_direction_ccw_1.3dffaadc.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_direction_cw.075c1730.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_direction_cw_1.0d8f9301.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_direction_down.531edd48.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_direction_down_999.56bcfa23.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_direction_inward.29c0ed8a.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_direction_inward_999.29221403.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_direction_left.cc325d65.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_direction_left_999.3397283a.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_direction_outward.7c388a12.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_direction_outward_999.4cd91b14.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_direction_right.70dccfc5.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_direction_right_999.8c251efa.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_direction_shuffle.0bdc08b0.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_direction_up.f4029a80.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_direction_up_999.2c24f25f.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_disconnected.3cc9b0e7.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_download.1e6d735a.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_download_animated.c25fe72c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_draggable.da0671d4.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_draggable_large.e4bda42a.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_emoji.07a71bf8.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_emoji_active.b1a4efad.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_expand.55a47b0c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_expand_l.3b8f6b34.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_external_link.48227e72.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_external_link_active.69855296.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_external_link_sprite.0b292d50.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_external_link_white.ba4370e2.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_firmware_update-3.0e8a265a.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_folder.e5ceb5b6.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_followers.01ea0265.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_game_priority_warning.64842e1b.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_gamer_room.730988fc.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_haptic_intensity_default.9cd06a3a.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_haptic_intensity_high.a50c04d0.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_haptic_intensity_off.90db15f9.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_help.377359c3.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_host.bd3ef497.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_identify_devices.0e6bf7b8.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_info_solid_gray.b945e153.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_lock.8f4a479b.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_lock_white.c066cd4d.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_macro.1d733729.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_more.fb688d78.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_more_active.8e04906f.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_more_default.eb7284c1.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_more_g.32e1e984.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_more_horizontal.72cdcb2c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_nvidia_square.428fa903.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_obm.888208d6.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_obm_1.b37eed4a.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_obm_2.512f2e40.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_obm_3.4350a917.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_obm_4.379b007d.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_obm_error.7fee0731.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_obm_na.5e6daed8.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_obm_overlay_error.36277c8e.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_obm_overlay_sync.6c1ca10a.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_open_to_link.845ace35.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_productivity_multi_device_pairing.a7a2c84d.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_razer_wordmark.5f19496e.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_refresh-1.856d6176.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_refresh-1.green.5d467aff.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_refresh.80aa16c3.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_refresh.green.10a444da.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_refresh_gamelibrary.5f8edb51.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_refresh_gamelibrary.green.66e2a41e.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_refresh_white.80aa16c3.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_release.45f570dc.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_search-1.900a743d.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_search.b84dee08.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_search.green.f5e350b7.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_search.grey.7c0cb7bb.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_secondaryfunction-1.734f766c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_secondaryfunction.e4c96a5d.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_sensitivity_xy.b9eb5286.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_sensitivity_xy_active.39d46352.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_sensitivity_xy_disabled.3a6ee34e.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_settings-2.07e96d4c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_sidepanel.e53fef93.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_sidepanel_a.90d67a6e.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_small_blur_cone.9c492dd7.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_small_cone.8ec07c8a.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_sync.c57b3cca.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_tutorial_book.8b20c805.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_tutorial_book_active.bc3b0a42.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_visualizer_off.d6495ee1.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_visualizer_on.fc7ee6b2.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_warning.6c0cd78b.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_wifi.bceb23ca.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_wifi_device.19a8e226.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/icon_wifi_no.64ffc4f3.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/immersive-experience.4c26b1b3.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/indentify-btn.49c26dae.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/indeterminate-bar.c53ed439.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/indicator.b7ce7af4.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/info-icon.769264c1.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/install_chroma.85d4bc96.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/install_sensahd.ede57284.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/installation_cover_placeholder.c5d354c7.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/installation_logo_placeholder.6ca1bda8.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/instant.c9629055.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/introduction_background.f3dc376c.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/link-btn.fed18bb7.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/link-hovered-btn.0fde7f57.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/loading-spinner.103f03a5.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/logo_chroma_startup_beta.8f2d3f37.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/logo_chroma_startup_v2.8f2d3f37.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/logo_chromaconnect.f0c4f6e0.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/logo_chromastudio.10d1b68e.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/logo_feedback.0ee7f6c6.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/logo_hue.aa7ef6bc.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/logo_nanoleaf.0e61b1d9.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/logo_synapse.bc241e5e.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/logo_tour.c14123f7.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/logo_visualizer.ec492189.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/long-press-gray.b6251ea4.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/mood-analyser.69c0b884.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/more-info-green.97803e98.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/more-info.573f407b.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/nav_back_arrow.0203563a.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/nav_fwd_arrow.8ceda865.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/offline-badge.830dc864.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/path.0086a00e.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/pen_edit_hover.c995cdb0.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/person.3b8e4f9c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/placeholder_game_icon.17a60ecb.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/play_station_dual_sense_icon.bd6a6c3d.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/play_station_logo_icon.8613ca7f.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/plus.a386742c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/power-off-btn.32ef0657.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/power-on-btn.aaab82c7.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/preloader.ef2d0235.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/press-and-hold.0c1d60a8.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/profile-default.f608d82c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/profile-spinner.157bab13.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/profile-unsupported.671bbbc6.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/profile_migration_logo.e07288dd.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/ps-circle.2f4a4594.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/ps-square.1bc237d1.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/ps-triangle.f73de746.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/ps-x.aef0661c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/qr-code.e47e48d3.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/quick_effect.21cccb5e.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/razer-resonance.1c6e38fe.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/razer_wordmark_chroma.0709fcef.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/red.99a70e7d.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/remove-icon.c6dead91.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/require_macro_module_icon.20694b5c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/require_synapse_icon.d5e656b0.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/save-white.783e6aa4.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/screen-sync.038e2b6e.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/scrollmode_switch_bg.cd01ecda.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/scrollmode_switch_top.5d132bac.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/sensa_hd.1e2053f0.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/sensa_hd_v2_logo.2a6768e1.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/service_gold_and_silver.12f2d9c9.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/services_community_placeholder.50541baa.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/services_store_placeholder.9f5d3c9a.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/services_support_placeholder.62c592fb.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/slow.8b9c0df7.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/snap_tap_icon.fdbdd616.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/spatial_gamemode_animated.5ead578d.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/spatial_stereo.454d926c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/spatial_surround.219afdd2.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/spatial_widening.4304e637.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/spinner.ef2d0235.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/split_arrow.61fe5435.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/standard.cbf1362d.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/star.1d11a1b8.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/stepper_down.349f755c.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/stepper_up.dcb04520.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/synapse-ai-open.2fb76614.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/synapse-ai.aa585cbf.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/synapse_profile_migration.c3622288.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/thumbs_down.1581c2be.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/thumbs_up.550d225b.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/thx_logo.2a283c30.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/tooltip_exclamationmark.cc8fb226.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/tooltip_questionmark.96138d2f.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/unknown_game.cf6ed220.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/unlink-btn.db633bad.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/unlink-hovered-btn.67ac688d.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/user.53ceca5f.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/wallpaper-byte-thumbnail.d1bbd280.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/wallpaper-byte.a9793ba5.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/wallpaper-chromasome-thumbnail.932b4ee4.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/wallpaper-chromasome.db400943.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/wallpaper-cyber-city-thumbnail.acd2826f.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/wallpaper-cyber-city.b0fde5e7.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/wallpaper-neon-thumbnail.0c301c70.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/wallpaper-neon.c80052c3.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/wallpaper-prism-thumbnail.451431b4.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/wallpaper-prism.de371358.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/wallpaper-ridges-thumbnail.57c6f4c6.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/wallpaper-ridges.f08e7ad1.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/wallpaper-scatter-thumbnail.95cd71bc.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/wallpaper-scatter.f963999b.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/wallpaper-swarm-thumbnail.18e95eaa.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/wallpaper-swarm.2c2d63ff.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/wallpaper-vortex-thumbnail.53abce29.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/wallpaper-vortex.ae48b7b5.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/wallpaper-weave-thumbnail.3e1998a1.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/wallpaper-weave.0b9624b8.avif', 'https://apps.razer.com/chroma-app/dashboard/static/media/warning-icon.b0086fcc.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/warning.95a829f6.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/wdl_icon.90a16702.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/window-big-icon.0ec8a269.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/windows_dynamic_lighting_active_icon.07524369.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/windows_dynamic_lighting_icon.00836c88.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/windows_logo.8fb1e7e2.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/xbox-a-white.ddb51c5e.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/xbox-b-white.603dea15.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/xbox-o-white.722d78b0.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/xbox-x-white.16ac9300.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/xbox-y-white.7078f657.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/yellow.a30299c6.svg', 'https://apps.razer.com/chroma-app/dashboard/static/media/z-spinner.07b69ca1.svg', 'https://apps.razer.com/chroma-app/dashboard/sw.html', 'https://apps.razer.com/installer/assets/index.4c6e4518.js', 'https://apps.razer.com/installer/index.html', 'https://apps.razer.com/installer/manifest.json', 'https://apps.razer.com/installer/manifest.webmanifest', 'https://apps.razer.com/installer/sw.html', 'https://apps.razer.com/notification-manager/favicon.ico', 'https://apps.razer.com/notification-manager/robots.txt', 'https://apps.razer.com/notification-manager/static/css/Root.ece81d56.chunk.css', 'https://apps.razer.com/notification-manager/static/css/SystemRestartRequiredWindow.c1a8ea66.chunk.css', 'https://apps.razer.com/notification-manager/static/css/main.505ec086.css', 'https://apps.razer.com/notification-manager/static/js/121.25fd52d7.chunk.js', 'https://apps.razer.com/notification-manager/static/js/189.4162cf2f.chunk.js', 'https://apps.razer.com/notification-manager/static/js/190.efa83b81.chunk.js', 'https://apps.razer.com/notification-manager/static/js/207.842523e1.chunk.js', 'https://apps.razer.com/notification-manager/static/js/250.5f99dc7e.chunk.js', 'https://apps.razer.com/notification-manager/static/js/493.5a710632.chunk.js', 'https://apps.razer.com/notification-manager/static/js/497.3d2857ef.chunk.js', 'https://apps.razer.com/notification-manager/static/js/520.c02f0f93.chunk.js', 'https://apps.razer.com/notification-manager/static/js/655.9f870149.chunk.js', 'https://apps.razer.com/notification-manager/static/js/828.c5d5174f.chunk.js', 'https://apps.razer.com/notification-manager/static/js/959.ce6b84d6.chunk.js', 'https://apps.razer.com/notification-manager/static/js/971.914e5042.chunk.js', 'https://apps.razer.com/notification-manager/static/js/Root.bcaae7e7.chunk.js', 'https://apps.razer.com/notification-manager/static/js/SystemRestartRequiredWindow.fe47ac6c.chunk.js', 'https://apps.razer.com/notification-manager/static/js/main.e3ad4f78.js', 'https://apps.razer.com/notification-manager/static/js/main.e3ad4f78.js.LICENSE.txt', 'https://apps.razer.com/notification-manager/static/media/icon-direction-cw.a7108f69.svg', 'https://apps.razer.com/notification-manager/static/media/icon_arrow_down_long.18cdc561.svg', 'https://apps.razer.com/notification-manager/static/media/icon_arrow_left_long.07c7b93d.svg', 'https://apps.razer.com/notification-manager/static/media/icon_arrow_up_long.ae18082e.svg', 'https://apps.razer.com/notification-manager/static/media/icon_close.4f578909.svg', 'https://apps.razer.com/notification-manager/static/media/icon_direction_acw.1ef071f8.svg', 'https://apps.razer.com/notification-manager/static/media/immersive-experience-logo.449c46e6.svg', 'https://apps.razer.com/notification-manager/static/media/razer-icon.bb1d04ab.svg', 'https://apps.razer.com/notification-manager/static/media/razer-ths.d6985a25.svg', 'https://apps.razer.com/notification-manager/static/media/times.79860c29.svg', 'https://apps.razer.com/notification-manager/sw.html', 'https://apps.razer.com/synapse/assets/js/@sentry/react@7.72.0/react.js', 'https://apps.razer.com/synapse/assets/js/@sentry/tracing@6.19.7/tracing.js', 'https://apps.razer.com/synapse/assets/js/buffer@6.0.3/buffer.js', 'https://apps.razer.com/synapse/assets/js/pkijs@3.0.15/pkijs.js', 'https://apps.razer.com/synapse/assets/js/razer-config@latest/index.global.js', 'https://apps.razer.com/synapse/assets/js/react-dom/18.2.0/umd/react-dom.production.min.js', 'https://apps.razer.com/synapse/assets/js/react-redux/8.0.5/react-redux.min.js', 'https://apps.razer.com/synapse/assets/js/react/18.2.0/umd/react.production.min.js', 'https://apps.razer.com/synapse/dashboard/DualDongleCompatibleDevices.json', 'https://apps.razer.com/synapse/dashboard/Synapse2Devices.json', 'https://apps.razer.com/synapse/dashboard/Windows10Devices.json', 'https://apps.razer.com/synapse/dashboard/XboxDevices.json', 'https://apps.razer.com/synapse/dashboard/XboxHeadsets.json', 'https://apps.razer.com/synapse/dashboard/icon.ico', 'https://apps.razer.com/synapse/dashboard/static/css/4608.0132129c.chunk.css', 'https://apps.razer.com/synapse/dashboard/static/css/55.9bcecc0b.chunk.css', 'https://apps.razer.com/synapse/dashboard/static/css/6505.9782778c.chunk.css', 'https://apps.razer.com/synapse/dashboard/static/css/7497.97b31176.chunk.css', 'https://apps.razer.com/synapse/dashboard/static/css/App.6bcb6130.chunk.css', 'https://apps.razer.com/synapse/dashboard/static/css/IotPopupRoot.56b22315.chunk.css', 'https://apps.razer.com/synapse/dashboard/static/css/MapAILauncher.e786a9fb.chunk.css', 'https://apps.razer.com/synapse/dashboard/static/css/MapAudio.04dd5eb9.chunk.css', 'https://apps.razer.com/synapse/dashboard/static/css/MapBrightnessGlobal.5363e69e.chunk.css', 'https://apps.razer.com/synapse/dashboard/static/css/MapDialFunction.5363e69e.chunk.css', 'https://apps.razer.com/synapse/dashboard/static/css/MapDynamicKeyStroke.76705c11.chunk.css', 'https://apps.razer.com/synapse/dashboard/static/css/MapPerfect180.d3e2a0cc.chunk.css', 'https://apps.razer.com/synapse/dashboard/static/js/1206.0e783554.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/134.c7f8c5ad.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/1641.57daf71e.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/1642.a9340240.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/2280.ce5be4d4.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/2280.ce5be4d4.chunk.js.LICENSE.txt', 'https://apps.razer.com/synapse/dashboard/static/js/2523.3ae07e4f.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/2797.dea8532f.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/3497.7d55a1da.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/3875.bf75aa83.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/3967.4d1ebef7.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/4608.1b11ed74.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/489.705df432.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/4901.924ed0b3.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/5101.cf0212cd.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/5314.c930ea96.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/5342.915f77f3.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/5408.ce797381.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/5424.595028b7.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/55.2485ad4f.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/55.2485ad4f.chunk.js.LICENSE.txt', 'https://apps.razer.com/synapse/dashboard/static/js/644.00ade19f.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/6505.7860a19e.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/7036.4910dc9c.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/7151.28081cae.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/7248.9843af95.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/7315.fba67473.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/7497.6ced898f.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/7714.6c6afe7b.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/7714.6c6afe7b.chunk.js.LICENSE.txt', 'https://apps.razer.com/synapse/dashboard/static/js/7844.e6e4aacd.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/8818.05d7b95f.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/9388.fb994df1.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/9632.82ff6266.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/9632.82ff6266.chunk.js.LICENSE.txt', 'https://apps.razer.com/synapse/dashboard/static/js/9689.7f5336da.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/App.2b77f3ac.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/AppFolderInstallationChecker.47eb80a5.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/DynamicSensitivityTutorialIcon.0fb9521d.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/DynamicSensitivityTutorialPopup.cec9d1b8.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/IotPopupRoot.82dbcd7d.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapAILauncher.d6e96182.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapAppSpecific.5d758194.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapAudio.ed90f2bc.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapBrightness.950d63dc.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapBrightnessGlobal.ab6ec5f9.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapControlKnobFunction.2647c33d.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapControllerPlaystation.8c43edcb.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapControllerV2.8e00369e.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapDefault.8ef08e47.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapDialFunction.37d2dd27.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapDisable.8c4f394a.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapDynamicKeyStroke.019bf61a.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapGlobalSensitivity.32c16231.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapGlobalSwitchProfile.070829ff.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapHyper.2a28787e.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapInterDevice.e9a2fc13.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapJoyStick.cc5af30e.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapKeyboard.1f448336.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapKeyboardCombineMouse.4284847f.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapLaunch.f5f60d32.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapLighting.46442577.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapMacro.db7f902b.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapMacroKey.e99c0d0c.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapMedia.e485c1bd.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapMouse.c780c3f7.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapPerfect180.518a38b0.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapPerfect180GameList.e4e51bc9.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapRoller.39644ad2.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapScrolling.cfc3774d.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapSensitivity.e90a592e.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapSwitchKeymap.6838f734.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapSwitchProfile.f2cdd102.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapText.0bae1f23.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/MapWindows.7e645d44.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/main.2d6ea509.js.LICENSE.txt', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsAudioAprilParser.14acd3f6.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsAudioAvneraParser.a4118f3a.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsAudioBillieT1Parser.a9a8064f.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsAudioMixerParser.74a9c552.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsAudioMxicMabelT1Parser.82fc0f4c.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsAudioMxicMabelT1_ecrParser.5dd4695f.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsAudioMxicParser.8589f370.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsAudioNXPParser.b0cc3afd.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsAudioOdessaT2WirelessParser.c29b0f1a.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsAudioValkyrieParser.134667e2.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsKateT2Parser.0420a8c0.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsNommoV2Parser.87517fee.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsPWMPCFanParser.88d4e1e9.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsProtocol25Controller8kParser.4e026ad7.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsProtocol25ControllerNotificationParser.5f86e4c1.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsProtocol25ControllerParser.68935389.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsProtocol25EstherParser.a6fbbf28.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsProtocol25GlitterParser.1aa013bb.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsProtocol25KeypadParser.1658f358.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsProtocol25OledParser.919300e1.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsProtocol25PSArcadeControllerParser.e307c4e3.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsProtocol25Parser.5117b915.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsProtocol25PlayStationControllerParser.3a2e5f75.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsProtocol30OledParser.4d6805e8.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsProtocol30Parser.f4cbec54.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsProtocol40Parser.8e91a620.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsProtocol40ParserEarbuds.a742bcc9.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsProtocol40ParserHeadset.732ad266.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsProtocolElsaParser.d1957b4e.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/rzHardwareEventsProtocolLaylaParser.2b14a790.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/trans-de.7c253a40.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/trans-en.7231bcbf.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/trans-es.7cdf5c31.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/trans-fr.d495b6ba.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/trans-ja.ec71702c.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/trans-kr.1a6dd693.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/trans-pt-BR.3d155f4d.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/trans-ru.e5b8e57a.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/trans-zh-CN.592dcc69.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/js/trans-zh-TW.515e43ce.chunk.js', 'https://apps.razer.com/synapse/dashboard/static/media/Gamer%20Room%20Dashboard%20Tutorial%201.080f80fb.mp4', 'https://apps.razer.com/synapse/dashboard/static/media/Gamer%20Room%20Dashboard%20Tutorial%202.b4e338ae.mp4', 'https://apps.razer.com/synapse/dashboard/static/media/Icon-Rectangle.f700793d.svg', 'https://apps.razer.com/synapse/dashboard/static/media/Icon-SensaHD.e78764e4.svg', 'https://apps.razer.com/synapse/dashboard/static/media/Synapse%20Dashboard%20Tutorial.4d4e2f9c.mp4', 'https://apps.razer.com/synapse/dashboard/static/media/add_wifi_device.60d9fd5b.svg', 'https://apps.razer.com/synapse/dashboard/static/media/aether-bulb-marketing-image.2048a07b.avif', 'https://apps.razer.com/synapse/dashboard/static/media/aether-lamp-pro-marketing-image.57b787df.avif', 'https://apps.razer.com/synapse/dashboard/static/media/aether-strip-marketing-image.797da4bf.avif', 'https://apps.razer.com/synapse/dashboard/static/media/alexa.110b43c3.avif', 'https://apps.razer.com/synapse/dashboard/static/media/alexa.b9b62050.svg', 'https://apps.razer.com/synapse/dashboard/static/media/animated_startup_dotted_scaling.d5d9ac9c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/app-gamer-room-icon.01c86f10.svg', 'https://apps.razer.com/synapse/dashboard/static/media/app-streaming-icon.6be479a2.svg', 'https://apps.razer.com/synapse/dashboard/static/media/arcade-controller-disable.ce6508f3.svg', 'https://apps.razer.com/synapse/dashboard/static/media/arcade-controller-fw-update-disable.3348302b.svg', 'https://apps.razer.com/synapse/dashboard/static/media/background_glow.43f70cb2.svg', 'https://apps.razer.com/synapse/dashboard/static/media/big_synapse_4.69474e71.svg', 'https://apps.razer.com/synapse/dashboard/static/media/blue.c01cdc30.svg', 'https://apps.razer.com/synapse/dashboard/static/media/card_icon.43e3a930.avif', 'https://apps.razer.com/synapse/dashboard/static/media/chat-more.97b564e1.svg', 'https://apps.razer.com/synapse/dashboard/static/media/check-icon-normal.921ce9cb.svg', 'https://apps.razer.com/synapse/dashboard/static/media/chroma_studio.55db6875.svg', 'https://apps.razer.com/synapse/dashboard/static/media/chroma_sync_v3_static.bdf2ceeb.svg', 'https://apps.razer.com/synapse/dashboard/static/media/circle.90ad9590.svg', 'https://apps.razer.com/synapse/dashboard/static/media/clockwise-gray.8b2c0b15.svg', 'https://apps.razer.com/synapse/dashboard/static/media/clockwise.eca45a25.svg', 'https://apps.razer.com/synapse/dashboard/static/media/close-red.ac5bd6f2.svg', 'https://apps.razer.com/synapse/dashboard/static/media/close-white.58893552.svg', 'https://apps.razer.com/synapse/dashboard/static/media/close_button.5144c49d.svg', 'https://apps.razer.com/synapse/dashboard/static/media/cloud-circle-gray.fe220500.svg', 'https://apps.razer.com/synapse/dashboard/static/media/cloud-yellow.3957bb55.svg', 'https://apps.razer.com/synapse/dashboard/static/media/color_picker.b2c4481d.svg', 'https://apps.razer.com/synapse/dashboard/static/media/color_picker_hover.c1c1c043.svg', 'https://apps.razer.com/synapse/dashboard/static/media/common-windows-11.d477cadb.svg', 'https://apps.razer.com/synapse/dashboard/static/media/computer-circle-gray.262fc6ea.svg', 'https://apps.razer.com/synapse/dashboard/static/media/controller-disable.a11aa934.svg', 'https://apps.razer.com/synapse/dashboard/static/media/controller_icon.18ddf9a7.svg', 'https://apps.razer.com/synapse/dashboard/static/media/counter-clockwise-gray.a5d7275a.svg', 'https://apps.razer.com/synapse/dashboard/static/media/counter-clockwise.93ff0031.svg', 'https://apps.razer.com/synapse/dashboard/static/media/cyan.02647853.svg', 'https://apps.razer.com/synapse/dashboard/static/media/dial-mapping.36cf0d1f.svg', 'https://apps.razer.com/synapse/dashboard/static/media/disable_palette.03c60895.svg', 'https://apps.razer.com/synapse/dashboard/static/media/discover-more-razer-apps-2x.2f6a6bb1.avif', 'https://apps.razer.com/synapse/dashboard/static/media/double-press.4e4a3975.svg', 'https://apps.razer.com/synapse/dashboard/static/media/dynamic_key_stroke_icon.c4bd98bb.svg', 'https://apps.razer.com/synapse/dashboard/static/media/earbuds-disable.6f9e24da.svg', 'https://apps.razer.com/synapse/dashboard/static/media/eq_reset.e0c3c09c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/eq_reset_active.37c570d3.svg', 'https://apps.razer.com/synapse/dashboard/static/media/eq_reset_hover.186df33c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/exclamation-circle-gray.73839f52.svg', 'https://apps.razer.com/synapse/dashboard/static/media/fast.43db44c4.svg', 'https://apps.razer.com/synapse/dashboard/static/media/flagged-development.f72fa3c2.svg', 'https://apps.razer.com/synapse/dashboard/static/media/flagged-stolen.ae7e0883.svg', 'https://apps.razer.com/synapse/dashboard/static/media/footsteps-scaling-animation.9ae7484f.svg', 'https://apps.razer.com/synapse/dashboard/static/media/game-more.423a334f.svg', 'https://apps.razer.com/synapse/dashboard/static/media/gamer-room-bg-image@3x.ed0ae6ff.avif', 'https://apps.razer.com/synapse/dashboard/static/media/gamer_room_hotspot_animation.53dd5566.svg', 'https://apps.razer.com/synapse/dashboard/static/media/green.9abd2946.svg', 'https://apps.razer.com/synapse/dashboard/static/media/guest.00470cfc.svg', 'https://apps.razer.com/synapse/dashboard/static/media/headset-disable.6cb91cff.svg', 'https://apps.razer.com/synapse/dashboard/static/media/hyperspeed-dongle-3x-5-3x.443a65a8.avif', 'https://apps.razer.com/synapse/dashboard/static/media/hyperspeed-dongle-3x.db5aa184.avif', 'https://apps.razer.com/synapse/dashboard/static/media/hyperspeed-dongle-v2-3x.dac666a1.avif', 'https://apps.razer.com/synapse/dashboard/static/media/icon-multidevicepairing2.af8657a6.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon-multideviceparing.9f560b69.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_actuation_point.bbadbed4.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_add.c95a8d74.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_add_key_light_outline.2bc5f2e7.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_add_smart_home_device_outline.01f8b64d.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_add_w.0fc3f789.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_addon_error.5a00577f.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_app.b648a5e5.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_arrow_left_thin.e6d37c55.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_arrow_right_thin.bef8ca32.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_arrow_short_right.5a823bac.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_audio_3.b1be5331.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_audio_enhancement_thx.e501de27.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_audio_profile_custom.bf7f9b0f.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_audio_profile_default.1cc654a4.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_audio_profile_esports.e9d29253.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_audio_profile_game.29dccb25.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_audio_profile_mic_boost.04a476a1.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_audio_profile_movie.ab5bcd10.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_audio_profile_music.63287106.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_audio_profile_new_default.b985e049.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_back_arrow.b39e4841.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_battery_0.d600fc0a.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_battery_10.5a0a21e9.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_battery_100.b00b88f9.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_battery_20.5573858b.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_battery_30.2ea266e0.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_battery_40.425e62c7.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_battery_50.b36451e7.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_battery_60.ca9e0c58.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_battery_70.73ff3b3b.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_battery_80.cabac91c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_battery_90.f59d2a3d.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_battery_charging.99e70522.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_battery_charging_100.d01170a4.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_battery_disconnected.e5f74ae3.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_battery_error.44052666.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_battery_graph.5140e4be.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_battery_paused.087ee1a5.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_camera.0eefa3e2.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_camera.green.97c86790.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_charactermap.025aae0b.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_charactermap_active.3c3d7fb3.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_close.130e45fb.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_close.55fe41f1.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_close_enclosed.6056b667.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_close_enclosed_a.83aff4bb.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_close_green.45f61360.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_close_white.8ab462b8.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_closepanel.86903958.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_cone.7bf8041f.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_app_specific.ff929e45.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_app_specific_a.3502648e.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_audio_function.36f4e93d.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_audio_function_a.5e839cd7.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_brightness.7a95c958.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_brightness_a.570b75be.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_brightness_global.755a1ebf.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_brightness_global_a.dadb5e34.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_controller.6037bdf8.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_controller_a.b8c514ca.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_default.46d77571.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_default_a.0946ac79.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_disable.52df003a.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_disable_a.6b71a2b4.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_hypershift.6c83f48a.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_hypershift_a.33a591f6.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_interdevice.9b1fc6e9.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_interdevice_a.87c34f05.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_joystick.f5f05356.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_joystick_a.76f1ea9f.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_keyboard.08cddd8c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_keyboard_a.7051c99b.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_keymap.cb5ba1f0.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_keymap_a.e27c970d.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_launch.3b800ccf.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_launch_a.52c03b9d.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_macro.243cd8e5.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_macro_a.27e913c3.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_mouse.d7500793.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_mouse_a.e80d52da.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_mouse_scrolling.fd95e298.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_mouse_scrolling_a.c975098f.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_mouse_sensitivity.cd4e347f.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_mouse_sensitivity_a.7f79e597.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_multidial.50aa8a22.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_multidial_a.aff8cb37.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_multidial_white.c56d5b56.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_multimedia.800d8c90.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_multimedia_a.b2da1c02.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_perfect180.53ef2a6c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_perfect180_a.9b62bbd2.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_switch_device_profile.88b9f2aa.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_switch_device_profile_a.942d360a.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_text.3259fd59.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_text_a.a7d11e49.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_windows_shortcut.580f7d02.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_config_windows_shortcut_a.3751588d.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_default.170f7482.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_device_accessories.af262686.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_device_chromahdk.c23d595f.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_device_headphone.0e80d85a.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_device_keyboard.e2c33997.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_device_mat.3752fc04.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_device_mouse.9d31d656.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_device_off.0a0b5f8a.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_device_power_state_off.6b8c9694.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_direction_ccw.e34b12f6.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_direction_ccw_1.3dffaadc.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_direction_cw.075c1730.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_direction_cw_1.0d8f9301.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_direction_down.531edd48.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_direction_down_999.56bcfa23.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_direction_inward.29c0ed8a.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_direction_inward_999.29221403.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_direction_left.cc325d65.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_direction_left_999.3397283a.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_direction_outward.7c388a12.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_direction_outward_999.4cd91b14.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_direction_right.70dccfc5.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_direction_right_999.8c251efa.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_direction_shuffle.0bdc08b0.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_direction_up.f4029a80.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_direction_up_999.2c24f25f.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_download.1e6d735a.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_download_animated.c25fe72c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_draggable_large.e4bda42a.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_emoji.07a71bf8.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_emoji_active.b1a4efad.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_expand.55a47b0c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_expand_l.3b8f6b34.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_external_link.48227e72.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_external_link.845ace35.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_external_link_active.69855296.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_external_link_green.f2d03392.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_external_link_sprite.0b292d50.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_external_link_white.ba4370e2.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_firmware_update-3.0e8a265a.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_folder.e5ceb5b6.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_followers.01ea0265.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_game_priority_warning.64842e1b.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_gamer_room.730988fc.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_gamer_room_app.4c75473f.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_help.377359c3.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_host.bd3ef497.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_identify_devices.0e6bf7b8.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_lock.8f4a479b.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_macro.1d733729.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_mobile_download.858c66c9.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_more.fb688d78.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_more_70.a6ba9f0c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_more_active.8e04906f.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_more_default.eb7284c1.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_more_g.32e1e984.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_more_horizontal-5.72cdcb2c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_more_horizontal.72cdcb2c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_new_iot_device_tooltip.990363a0.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_not_found.98525e61.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_nvidia_square.428fa903.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_obm.888208d6.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_obm_1.b37eed4a.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_obm_2.512f2e40.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_obm_3.4350a917.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_obm_4.379b007d.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_obm_error.7fee0731.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_obm_na.5e6daed8.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_obm_overlay_error.36277c8e.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_obm_overlay_sync.6c1ca10a.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_open_to_link.845ace35.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_pen_edit.2d7a4ded.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_productivity_multi_device_pairing.a7a2c84d.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_razer_wordmark.5f19496e.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_refresh-1.856d6176.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_refresh-1.green.5d467aff.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_refresh-2.de191fed.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_refresh.80aa16c3.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_refresh_3.4e3a6824.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_refresh_white.80aa16c3.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_release.45f570dc.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_search.b84dee08.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_search.green.f5e350b7.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_secondaryfunction-1.734f766c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_secondaryfunction.e4c96a5d.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_sensitivity_xy.b9eb5286.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_sensitivity_xy_active.39d46352.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_sensitivity_xy_disabled.3a6ee34e.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_settings-2.07e96d4c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_sidepanel.e53fef93.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_sidepanel_a.90d67a6e.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_small_blur_cone.9c492dd7.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_small_cone.8ec07c8a.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_success_gray.14655ce6.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_sync.c57b3cca.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_upload.3e232198.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_upload_in_black.4230f4d3.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_warning.6c0cd78b.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_wifi_add.5fd71806.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_wifi_device.19a8e226.svg', 'https://apps.razer.com/synapse/dashboard/static/media/icon_wifi_error.a355ac62.svg', 'https://apps.razer.com/synapse/dashboard/static/media/indeterminate-bar.c53ed439.svg', 'https://apps.razer.com/synapse/dashboard/static/media/indicator.b7ce7af4.svg', 'https://apps.razer.com/synapse/dashboard/static/media/info-icon.769264c1.svg', 'https://apps.razer.com/synapse/dashboard/static/media/info_outline_gray.30849826.svg', 'https://apps.razer.com/synapse/dashboard/static/media/install_chroma.85d4bc96.avif', 'https://apps.razer.com/synapse/dashboard/static/media/install_sensahd.ede57284.avif', 'https://apps.razer.com/synapse/dashboard/static/media/installation_cover_placeholder.c5d354c7.avif', 'https://apps.razer.com/synapse/dashboard/static/media/instant.c9629055.svg', 'https://apps.razer.com/synapse/dashboard/static/media/introduction_background.f3dc376c.avif', 'https://apps.razer.com/synapse/dashboard/static/media/left-right-sensitivity.205407a8.svg', 'https://apps.razer.com/synapse/dashboard/static/media/left-sensitivity.c1c962f8.svg', 'https://apps.razer.com/synapse/dashboard/static/media/logo_alexa.b9b62050.svg', 'https://apps.razer.com/synapse/dashboard/static/media/logo_armory_exchange.089029fd.svg', 'https://apps.razer.com/synapse/dashboard/static/media/logo_armory_workshop.9cfc256a.svg', 'https://apps.razer.com/synapse/dashboard/static/media/logo_chromaconnect.f0c4f6e0.svg', 'https://apps.razer.com/synapse/dashboard/static/media/logo_chromastudio.10d1b68e.svg', 'https://apps.razer.com/synapse/dashboard/static/media/logo_feedback.0ee7f6c6.svg', 'https://apps.razer.com/synapse/dashboard/static/media/logo_legacy_devices.13321b8b.svg', 'https://apps.razer.com/synapse/dashboard/static/media/logo_linked_games.b9bd8037.svg', 'https://apps.razer.com/synapse/dashboard/static/media/logo_macro.9a6b554a.svg', 'https://apps.razer.com/synapse/dashboard/static/media/logo_nanoleaf.0e61b1d9.svg', 'https://apps.razer.com/synapse/dashboard/static/media/logo_synapse.bc241e5e.svg', 'https://apps.razer.com/synapse/dashboard/static/media/logo_synapse_4_animnated.036c5094.svg', 'https://apps.razer.com/synapse/dashboard/static/media/logo_tour.c14123f7.svg', 'https://apps.razer.com/synapse/dashboard/static/media/logo_unsupported_devices.557ccedb.svg', 'https://apps.razer.com/synapse/dashboard/static/media/long-press-gray.b6251ea4.svg', 'https://apps.razer.com/synapse/dashboard/static/media/macro.4afae13e.avif', 'https://apps.razer.com/synapse/dashboard/static/media/more-info-green.97803e98.svg', 'https://apps.razer.com/synapse/dashboard/static/media/more-info.573f407b.svg', 'https://apps.razer.com/synapse/dashboard/static/media/mouse_calibration_1.f0c7bbe8.svg', 'https://apps.razer.com/synapse/dashboard/static/media/mouse_calibration_1_inverted.defc1125.svg', 'https://apps.razer.com/synapse/dashboard/static/media/mouse_calibration_2.518758cc.svg', 'https://apps.razer.com/synapse/dashboard/static/media/mouse_calibration_2_inverted.8ce2cf1f.svg', 'https://apps.razer.com/synapse/dashboard/static/media/mouse_calibration_complete.0fcb4d53.svg', 'https://apps.razer.com/synapse/dashboard/static/media/mouse_calibration_error.a227b74c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/nav_back_arrow.0203563a.svg', 'https://apps.razer.com/synapse/dashboard/static/media/nav_fwd_arrow.8ceda865.svg', 'https://apps.razer.com/synapse/dashboard/static/media/new_logo_synapse_4_animnated.5eb54d89.svg', 'https://apps.razer.com/synapse/dashboard/static/media/path.0086a00e.svg', 'https://apps.razer.com/synapse/dashboard/static/media/person.3b8e4f9c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/placeholder_game_icon.17a60ecb.svg', 'https://apps.razer.com/synapse/dashboard/static/media/plus.a386742c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/preloader.ef2d0235.svg', 'https://apps.razer.com/synapse/dashboard/static/media/press-and-hold.0c1d60a8.svg', 'https://apps.razer.com/synapse/dashboard/static/media/profile-default.f608d82c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/profile-spinner.157bab13.svg', 'https://apps.razer.com/synapse/dashboard/static/media/profile-unsupported.671bbbc6.svg', 'https://apps.razer.com/synapse/dashboard/static/media/profile_migration_logo.e07288dd.svg', 'https://apps.razer.com/synapse/dashboard/static/media/ps-btn-create.9005c933.svg', 'https://apps.razer.com/synapse/dashboard/static/media/ps-btn-options.8ba682f4.svg', 'https://apps.razer.com/synapse/dashboard/static/media/ps-btn-touchpad.de6cdf55.svg', 'https://apps.razer.com/synapse/dashboard/static/media/ps-circle.2f4a4594.svg', 'https://apps.razer.com/synapse/dashboard/static/media/ps-controller-disable.a16ccaff.avif', 'https://apps.razer.com/synapse/dashboard/static/media/ps-dpad-down.9e1ee273.svg', 'https://apps.razer.com/synapse/dashboard/static/media/ps-dpad-left.d522b514.svg', 'https://apps.razer.com/synapse/dashboard/static/media/ps-dpad-right.b17eab00.svg', 'https://apps.razer.com/synapse/dashboard/static/media/ps-dpad-up.f50b9853.svg', 'https://apps.razer.com/synapse/dashboard/static/media/ps-icon.54354df0.svg', 'https://apps.razer.com/synapse/dashboard/static/media/ps-l1.7ab7ec8b.svg', 'https://apps.razer.com/synapse/dashboard/static/media/ps-l2.d6f68c46.svg', 'https://apps.razer.com/synapse/dashboard/static/media/ps-left-right-sensitivity.ff6f7f6e.svg', 'https://apps.razer.com/synapse/dashboard/static/media/ps-left-sensitivity.3b796724.svg', 'https://apps.razer.com/synapse/dashboard/static/media/ps-left-thumbstick.7a424aa0.svg', 'https://apps.razer.com/synapse/dashboard/static/media/ps-r1.fe834e33.svg', 'https://apps.razer.com/synapse/dashboard/static/media/ps-r2.4e4120d8.svg', 'https://apps.razer.com/synapse/dashboard/static/media/ps-right-sensitivity.6d7d1a1b.svg', 'https://apps.razer.com/synapse/dashboard/static/media/ps-right-thumbstick.2b57fa61.svg', 'https://apps.razer.com/synapse/dashboard/static/media/ps-square.1bc237d1.svg', 'https://apps.razer.com/synapse/dashboard/static/media/ps-triangle.f73de746.svg', 'https://apps.razer.com/synapse/dashboard/static/media/ps-x.aef0661c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/qr-code-gamer-room.58677794.svg', 'https://apps.razer.com/synapse/dashboard/static/media/qr-code-key-light.f91e9fbe.svg', 'https://apps.razer.com/synapse/dashboard/static/media/qr-code.e47e48d3.svg', 'https://apps.razer.com/synapse/dashboard/static/media/razer_controller_setup_for_xbox.c9fccd0a.svg', 'https://apps.razer.com/synapse/dashboard/static/media/razer_wordmark_chroma.0709fcef.svg', 'https://apps.razer.com/synapse/dashboard/static/media/razer_xbox_headset.aaea54b6.svg', 'https://apps.razer.com/synapse/dashboard/static/media/red.99a70e7d.svg', 'https://apps.razer.com/synapse/dashboard/static/media/remove-icon.c6dead91.svg', 'https://apps.razer.com/synapse/dashboard/static/media/require_macro_module_icon.20694b5c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/require_synapse_icon.d5e656b0.svg', 'https://apps.razer.com/synapse/dashboard/static/media/right-sensitivity.73be8064.svg', 'https://apps.razer.com/synapse/dashboard/static/media/save-white.783e6aa4.svg', 'https://apps.razer.com/synapse/dashboard/static/media/scrollmode_switch_bg.cd01ecda.svg', 'https://apps.razer.com/synapse/dashboard/static/media/scrollmode_switch_top.5d132bac.svg', 'https://apps.razer.com/synapse/dashboard/static/media/see_password.123e5e09.svg', 'https://apps.razer.com/synapse/dashboard/static/media/service_gold_and_silver.12f2d9c9.avif', 'https://apps.razer.com/synapse/dashboard/static/media/services_community_placeholder.50541baa.avif', 'https://apps.razer.com/synapse/dashboard/static/media/services_store_placeholder.9f5d3c9a.avif', 'https://apps.razer.com/synapse/dashboard/static/media/services_support_placeholder.62c592fb.avif', 'https://apps.razer.com/synapse/dashboard/static/media/skeleton-device-list-animation.9fcf73cc.svg', 'https://apps.razer.com/synapse/dashboard/static/media/slow.8b9c0df7.svg', 'https://apps.razer.com/synapse/dashboard/static/media/snap_tap_icon.fdbdd616.svg', 'https://apps.razer.com/synapse/dashboard/static/media/spatial_gamemode_animated.5ead578d.svg', 'https://apps.razer.com/synapse/dashboard/static/media/spatial_stereo.454d926c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/spatial_surround.219afdd2.svg', 'https://apps.razer.com/synapse/dashboard/static/media/spatial_widening.4304e637.svg', 'https://apps.razer.com/synapse/dashboard/static/media/spinner.ef2d0235.svg', 'https://apps.razer.com/synapse/dashboard/static/media/split_arrow.61fe5435.svg', 'https://apps.razer.com/synapse/dashboard/static/media/standard.cbf1362d.svg', 'https://apps.razer.com/synapse/dashboard/static/media/star.1d11a1b8.svg', 'https://apps.razer.com/synapse/dashboard/static/media/stepper_down.349f755c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/stepper_up.dcb04520.svg', 'https://apps.razer.com/synapse/dashboard/static/media/synapse-ai-open.2fb76614.svg', 'https://apps.razer.com/synapse/dashboard/static/media/synapse-ai.aa585cbf.svg', 'https://apps.razer.com/synapse/dashboard/static/media/synapse_profile_migration.c3622288.svg', 'https://apps.razer.com/synapse/dashboard/static/media/thumbs_down.1581c2be.svg', 'https://apps.razer.com/synapse/dashboard/static/media/thumbs_up.550d225b.svg', 'https://apps.razer.com/synapse/dashboard/static/media/thx_logo.2a283c30.svg', 'https://apps.razer.com/synapse/dashboard/static/media/tooltip_exclamationmark.cc8fb226.svg', 'https://apps.razer.com/synapse/dashboard/static/media/tooltip_questionmark.96138d2f.svg', 'https://apps.razer.com/synapse/dashboard/static/media/user.53ceca5f.svg', 'https://apps.razer.com/synapse/dashboard/static/media/warning.95a829f6.svg', 'https://apps.razer.com/synapse/dashboard/static/media/window-big-icon.0ec8a269.svg', 'https://apps.razer.com/synapse/dashboard/static/media/windows_dynamic_lighting_active_icon.07524369.svg', 'https://apps.razer.com/synapse/dashboard/static/media/windows_dynamic_lighting_icon.00836c88.svg', 'https://apps.razer.com/synapse/dashboard/static/media/windows_logo.8fb1e7e2.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-a-3.c85cb7b9.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-a-white.ddb51c5e.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-b-1.3e7f0305.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-b-white.603dea15.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-button-left.956f0830.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-button-right.54513544.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-dpad-down.b22e39fe.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-dpad-left.91e17572.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-dpad-right.34fa065b.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-dpad-up.8f32398c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-icon.11f09412.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-leftjoystick-button.003f41bd.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-leftjoystick-down.8a28a654.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-leftjoystick-left.bd19a0fe.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-leftjoystick-press.a58c272c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-leftjoystick-right.d7503399.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-leftjoystick-up-7.dea6602a.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-menu.029cb487.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-o-white.722d78b0.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-rightjoystick-button.352667bf.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-rightjoystick-down.bb1eccbf.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-rightjoystick-left.57986288.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-rightjoystick-press.72ccb46d.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-rightjoystick-right.6eb651a2.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-rightjoystick-up.20cc1a34.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-trigger-left.4d0f408c.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-trigger-right.7dfd89a0.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-view.771d8231.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-x-1.4c09810f.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-x-white.16ac9300.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-y-1.9c2fb89a.svg', 'https://apps.razer.com/synapse/dashboard/static/media/xbox-y-white.7078f657.svg', 'https://apps.razer.com/synapse/dashboard/static/media/yellow.a30299c6.svg', 'https://apps.razer.com/synapse/dashboard/static/media/z-spinner.07b69ca1.svg', 'https://apps.razer.com/synapse/dashboard/sw.html', 'https://apps.razer.com/synapse/dashboard/synapse.svg', 'https://apps.razer.com/synapse/dashboard/synapse_beta.svg', 'https://apps.razer.com/systray/systrayv2/favicon.ico', 'https://apps.razer.com/systray/systrayv2/static/css/17.b4985ad8.chunk.css', 'https://apps.razer.com/systray/systrayv2/static/css/182.b4985ad8.chunk.css', 'https://apps.razer.com/systray/systrayv2/static/css/899.bd999847.chunk.css', 'https://apps.razer.com/systray/systrayv2/static/css/app.edb42686.chunk.css', 'https://apps.razer.com/systray/systrayv2/static/css/notifications.17a17651.chunk.css', 'https://apps.razer.com/systray/systrayv2/static/css/widget-chroma.c6c600d8.chunk.css', 'https://apps.razer.com/systray/systrayv2/static/css/widget-cortex.a1827fc6.chunk.css', 'https://apps.razer.com/systray/systrayv2/static/css/widget-gold.642370a1.chunk.css', 'https://apps.razer.com/systray/systrayv2/static/css/widget-spatial.fd30b276.chunk.css', 'https://apps.razer.com/systray/systrayv2/static/css/widget-surround.3a5efbd8.chunk.css', 'https://apps.razer.com/systray/systrayv2/static/css/widget-synapse.2d868f76.chunk.css', 'https://apps.razer.com/systray/systrayv2/static/js/11.a1118ebd.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/149.a4c4afde.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/17.5e5aba0c.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/175.d75497e6.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/182.ba21ee3e.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/185.40c862c8.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/234.41e1cdae.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/288.a60edc9f.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/362.dfbf42ec.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/408.d3cbcbdc.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/442.38bf4bf8.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/624.bd525d7b.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/714.e0396b4d.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/714.e0396b4d.chunk.js.LICENSE.txt', 'https://apps.razer.com/systray/systrayv2/static/js/843.600ba99f.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/899.8992db87.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/962.87a67dbe.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/990.b0fbe433.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/993.58715913.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/994.e8065c5b.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/994.e8065c5b.chunk.js.LICENSE.txt', 'https://apps.razer.com/systray/systrayv2/static/js/app.ee4bed7f.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/app.ee4bed7f.chunk.js.LICENSE.txt', 'https://apps.razer.com/systray/systrayv2/static/js/main.a19b6d43.js.LICENSE.txt', 'https://apps.razer.com/systray/systrayv2/static/js/notifications.4a7c9e47.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/razer-app.35d0ba0e.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/sentry.8999360d.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/widget-chroma.0b8b7320.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/widget-cortex.7fa3aaba.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/widget-gold.113c4c3d.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/widget-spatial.b5fdbae3.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/widget-surround.67a7a47b.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/js/widget-synapse.00b9a0ea.chunk.js', 'https://apps.razer.com/systray/systrayv2/static/media/battery-0.bd52ee72.svg', 'https://apps.razer.com/systray/systrayv2/static/media/battery-10.75e879ae.svg', 'https://apps.razer.com/systray/systrayv2/static/media/battery-100.de49333f.svg', 'https://apps.razer.com/systray/systrayv2/static/media/battery-20.8ee2d3e2.svg', 'https://apps.razer.com/systray/systrayv2/static/media/battery-30.a165e8b8.svg', 'https://apps.razer.com/systray/systrayv2/static/media/battery-40.89463c7a.svg', 'https://apps.razer.com/systray/systrayv2/static/media/battery-50.aef48272.svg', 'https://apps.razer.com/systray/systrayv2/static/media/battery-60.468df912.svg', 'https://apps.razer.com/systray/systrayv2/static/media/battery-70.0a9b3f68.svg', 'https://apps.razer.com/systray/systrayv2/static/media/battery-80.73550195.svg', 'https://apps.razer.com/systray/systrayv2/static/media/battery-90.6ec1f3a3.svg', 'https://apps.razer.com/systray/systrayv2/static/media/battery-charging-100.d01170a4.svg', 'https://apps.razer.com/systray/systrayv2/static/media/battery-charging.99e70522.svg', 'https://apps.razer.com/systray/systrayv2/static/media/battery-paused.baae9df7.svg', 'https://apps.razer.com/systray/systrayv2/static/media/guest.99887b67.svg', 'https://apps.razer.com/systray/systrayv2/static/media/icon_device_off.0b957d0a.svg', 'https://apps.razer.com/systray/systrayv2/static/media/logo_chroma-app.f76ff4e1.svg', 'https://apps.razer.com/systray/systrayv2/static/media/logo_chroma-beta.ed69d3a6.svg', 'https://apps.razer.com/systray/systrayv2/static/media/logo_chroma-visualizer.d14da9af.svg', 'https://apps.razer.com/systray/systrayv2/static/media/logo_synapse-beta.9ce3fa2d.svg', 'https://apps.razer.com/systray/systrayv2/static/media/logo_synapse.d685ec10.svg', 'https://apps.razer.com/systray/systrayv2/static/media/play.f92ae0ba.svg', 'https://apps.razer.com/systray/systrayv2/static/media/razer-deals.51fb4b49.svg', 'https://apps.razer.com/systray/systrayv2/static/media/razer-gold-256.674d3730.avif', 'https://apps.razer.com/systray/systrayv2/static/media/razer-gold-loading.5793f465.svg', 'https://apps.razer.com/systray/systrayv2/static/media/razer-insider.ecae78c6.svg', 'https://apps.razer.com/systray/systrayv2/static/media/razer-silver-loading.e1b8634f.svg', 'https://apps.razer.com/systray/systrayv2/static/media/restart-white.de2af777.svg', 'https://apps.razer.com/systray/systrayv2/static/media/user.53ceca5f.svg', 'https://apps.razer.com/systray/systrayv2/sw.html']) | set(STATIC_KNOWN)


STATIC_KNOWN['https://apps.razer.com/synapse/assets/index.json'] = ('6043723196e0a1fcf183f8ca1ba63597c7863d5657765169ae4e8ea1ba1e0ef8', 11944, {"Content-Type": 'application/json'})


STATIC_SEEDS.add('https://apps.razer.com/synapse/assets/index.json')


STATIC_KNOWN['https://apps.razer.com/synapse/assets/js/razer-config@latest/index.mjs'] = ('b916b37fcef987987f54c8ae8d7785c965572644056cfd90e23e9f0a634f1e7e', 6691, {"Content-Type": 'text/javascript'})


STATIC_SEEDS.add('https://apps.razer.com/synapse/assets/js/razer-config@latest/index.mjs')


STATIC_KNOWN['https://apps.razer.com/installer/'] = ('c87b859525e27f1f8a2a02ff791bf547c8c7602bb982c2ee260cca1a5c52e17d', 650, {'Content-Type': 'text/html', 'ETag': '"bbf47b2f0973c73f684c58a83f238fa3"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:16 GMT'})


STATIC_SEEDS.add('https://apps.razer.com/installer/')


STATIC_KNOWN['https://apps.razer.com/installer/favicon.svg'] = ('0d3bdd467e9607504a624dc7912a50d0b3a90895b0606877f0bab1719e1cdf03', 7714, {'Content-Type': 'image/svg+xml', 'ETag': '"fd18722da21d007cb6948acc57957157"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:16 GMT'})


STATIC_SEEDS.add('https://apps.razer.com/installer/favicon.svg')


STATIC_KNOWN['https://apps.razer.com/synapse/dashboard/AvailableDevices.json'] = ('5b905dc2f3de21d56ad9bdebb7a6c8fd98ecd17c198ab5e7bb71f5ae5e920fe4', 11047, {'Content-Type': 'application/json', 'ETag': '"b1b7c1ad7ac9550faff6a2ce9432365a"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:31 GMT'})


STATIC_SEEDS.add('https://apps.razer.com/synapse/dashboard/AvailableDevices.json')


STATIC_KNOWN['https://apps.razer.com/synapse/dashboard/XboxHeadsets.json'] = ('ddf9a219639c74fbebef0bcfcccc2d3597e719de3c6880f34d3d948c65dc3cc5', 1115, {'Content-Type': 'application/json', 'ETag': '"0ccc5672d9c6a44ed0c7f714945a83a9"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:31 GMT'})


STATIC_SEEDS.add('https://apps.razer.com/synapse/dashboard/XboxHeadsets.json')


STATIC_KNOWN['https://apps.razer.com/synapse/dashboard/inDevelopmentDevices.json'] = ('4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945', 2, {'Content-Type': 'application/json', 'ETag': '"d751713988987e9331980363e24189ce"', 'Last-Modified': 'Mon, 30 Nov 2026 09:10:34 GMT'})


STATIC_SEEDS.add('https://apps.razer.com/synapse/dashboard/inDevelopmentDevices.json')


STATIC_DISCOVERED = set(STATIC_SEEDS)


STATIC_REVISIONS = {}


STATIC_ARCHIVE = RESOURCE_ROOT / "application_snapshots"


STATIC_ROOTS = ('/synapse/assets/', '/synapse/dashboard/', '/chroma-app/dashboard/',
                '/background-manager/', '/notification-manager/', '/systray/systrayv2/', '/installer/')


APP_STATIC.update({'.html','.avif','.mp4','.txt','.wav'})


SHARED_INDEX = 'https://apps.razer.com/synapse/assets/index.json'
# Four verified Alisha sources declare this exact filename selector.
# Vendor GET returned the same 11944-byte, 117-entry public shared index.
# Local equivalence only, not a filtered-index acquisition authorization.
ALISHA_INDEX_ALIAS = SHARED_INDEX + '?filter=synapseAssets.json'
ALISHA_INDEX_BYTES = 11944
ALISHA_INDEX_SHA256 = '6043723196e0a1fcf183f8ca1ba63597c7863d5657765169ae4e8ea1ba1e0ef8'
# Fixed public static directory spellings, not arbitrary user query values.
# Only literal declarations in verified original sources trigger acquisition.
FILTER_INDEX_LIMIT = 4 * 1024**2
FILTER_INDEX_URLS = frozenset(SHARED_INDEX + '?filter=' + lead + 'synapse/assets/' + part + tail
    for lead in ('', '/') for part in ('js', 'css', 'fonts', 'imgs', 'videos') for tail in ('', '/'))


SHARED_REVISIONS = {}


APP_MIME.update({'.wav':{'audio/wav','audio/x-wav','audio/wave'}, '.html':{'text/html'}, '.avif':{'image/avif'}, '.mp4':{'video/mp4'}, '.txt':{'text/plain'}})


OPTIONAL_INDEX = 'https://app-assets.razer.com/manifest/synapse/modules/available-modules.json'


OPTIONAL_PREFIX = 'https://app-assets.razer.com/manifest/synapse/modules/'


CHROMA_STUDIO_METADATA = 'https://app-assets.razer.com/manifest/chroma/v2/chroma-studio.json'


CHROMA_AUDIO_METADATA = 'https://app-assets.razer.com/manifest/chroma/v2/audio-visualizer.json'


CHROMA_CONNECT_METADATA = 'https://app-assets.razer.com/manifest/chroma/v2/chroma-connect.json'


STUDIO_EMPTY_MANIFEST = 'https://apps.razer.com/synapse/chroma-studio/manifests/manifest-1.0.0.json'


SENSA_EMPTY_MANIFEST = 'https://apps.razer.com/chroma-app/sensa-hd/manifests/manifest-1.0.0.json'


EMPTY_RESOURCE_MANIFESTS = {STUDIO_EMPTY_MANIFEST, SENSA_EMPTY_MANIFEST}


EMPTY_RESOURCE_SHA256 = '412570a6ec93b402aeffd733799e3897a60319cd987a6f554c95a8af727f2e9c'


SETTINGS_HTML_SHA256 = '89f037ad9f4f93dc420625f6779c9a48b21a1b6ba9f26cbcb22e28e3c07b5991'


VISUALIZER_ICON = 'https://apps.razer.com/synapse/audio-visualizer/static/media/chroma_visualizer.19a5ed83.ico'


ORIGIN_REVISION_ALIASES = {
    'https://apps.razer.com/rz-user-profile-menu/index.html?__WB_REVISION__=6eaaa4c1565fad41a4e2f3fa84ed50d1': '50c97cc38920171a0f221f0aa46524b2ddd35abdbad3d99cdadbbe08eea915d2',
    # Original CDN GET verified; revision is not the served HTML MD5.
    'https://apps.razer.com/release-patch-note/index.html?__WB_REVISION__=f9d9cafd4fba1b34e9a1ea91f16475ef': '71fc166dcc8cc3d19a0a3eb7dc0ac040d821ba9dabfc9ad05babae3793f9833b',
    'https://apps.razer.com/chroma-app/settings/index.html?__WB_REVISION__=f3f760e02075b365cc3270a679bfa857': '89f037ad9f4f93dc420625f6779c9a48b21a1b6ba9f26cbcb22e28e3c07b5991',
    'https://apps.razer.com/chroma-app/sensa-hd/index.html?__WB_REVISION__=fb00ab21c1352dc0e63065a65b2691d1': '49cdbab5dfe0a4db838fe0ed85593d3a31b16e45d0b41280a867dc0529510f8a',
    'https://apps.razer.com/rz-app-menu/index.html?__WB_REVISION__=55dc0882c498d762ad098eabb17bec9b': '46b14d0eb21c6dc8c578c0e18e392897117ff1228a3f996640b8ab6ba0c61c99',
    'https://apps.razer.com/synapse/audio-visualizer/index.html?__WB_REVISION__=9db42730eb14e8511aa1d461910fe4d1': 'adc5427f1ffb445e7b8b0873aa2cc99935abbb0cdc3cb7bb4b30a45068dbabe0',
    'https://apps.razer.com/synapse/chroma-connect/index.html?__WB_REVISION__=898fdfce839c923161a71c4e3804435b': '5497c3b77a2c35fdf52a1048e04b1d7019d193494a806e8f8442f7d0d2959aa8',
    'https://apps.razer.com/synapse/chroma-studio/index.html?__WB_REVISION__=32d85af6551fb27b3ef174f7427688bd': '0817968b2863ea8f0b3eeaa33ba3f4abdc6f829c43b01b9a29bfc7fbfff18f62',
    'https://apps.razer.com/synapse/lighting-engine/index.html?__WB_REVISION__=444ef7077c7fbff32ff62d28e62bf411': 'f9a05e523f1e73d81887eedb9ccf4d6aa8a9838f8375d7a353b2798f5a31a3fe',
    'https://apps.razer.com/profile-migration/index.html?__WB_REVISION__=2bbd457b0e1b8deb3a1318f6703c436e': 'cf2ccf2ed1792e0943752461516d001c071247049ca4b00e77bb1e812c017143',
    'https://apps.razer.com/synapse/gms-proxy/index.html?__WB_REVISION__=14bd86084309e754beaee7d781c11d47': 'a46ab32692a004f924f94ff24f87a630af016134b00b8aa0a8df1dedb848ee1a',
    'https://apps.razer.com/feedback/index.html?__WB_REVISION__=d46b83cc2e5ccd53487540f43827cd72': '4860bc8a1311cdce4c0e8170be910aa56013e841fa5eccc730def696836563ae',
    'https://apps.razer.com/chroma-app/introduction-tour/index.html?__WB_REVISION__=176f34255432d4bccfff803ba32c8308': 'b642b78e832dfb324a5a14592b362a634a49fcb4ac2aa0acf2037185b95b9cb4',
    'https://apps.razer.com/synapse/settings/index.html?__WB_REVISION__=81c2d1551ebb7ce213b5910541e99dc9': 'a244323237a40dc9da347bab1ca0a7f25070fb9ba67d779c8bf5bfed774ebadd',
}


RIPPLE_VIDEO = 'https://apps.razer.com/synapse/assets/videos/ripple-animation-animout.mp4'


SENSA_ICON = 'https://apps.razer.com/chroma-app/sensa-hd/static/media/chroma_visualizer.19a5ed83.ico'


OBSERVED_STATIC_HASHES = {RIPPLE_VIDEO: '0d75ac85d8db0510fabe2608c90d09de551c22474181561b0a0cad7cdffe8791', SENSA_ICON: 'bb89188948ef092936c22a89d27e2e813f5dccf8af0a731bd9c98452cb49b044'}


HAPTIC_INDEX = 'https://apps.razer.com/hapticfolders/manifest.json'


OPTIONAL_SLUGS = {'chroma-studio','chroma-connect','audio-visualizer','philips-hue','nanoleaf','macro','alexa'}


OPTIONAL_ROOTS = tuple('/synapse/'+n+'/' for n in sorted(OPTIONAL_SLUGS)) + ('/chroma-app/settings/','/chroma-app/sensa-hd/','/synapse/lighting-engine/','/synapse/gms-proxy/','/rz-app-menu/','/profile-migration/','/feedback/','/chroma-app/introduction-tour/','/synapse/settings/')


OPTIONAL_ROOTS += ('/synapse/alexa-services/',)


STATIC_ROOTS += OPTIONAL_ROOTS + ('/hapticfolders/', '/natalie/')


APP_PAGES.update(OPTIONAL_ROOTS)


STATIC_DISCOVERED.update('https://apps.razer.com'+p for p in OPTIONAL_ROOTS)


STATIC_DISCOVERED.update({OPTIONAL_INDEX, CHROMA_STUDIO_METADATA, CHROMA_AUDIO_METADATA, CHROMA_CONNECT_METADATA, STUDIO_EMPTY_MANIFEST, SENSA_EMPTY_MANIFEST, VISUALIZER_ICON, HAPTIC_INDEX, 'https://apps.razer.com/chroma-app/dashboard/manifest.json'})


WORKER_SEEDS = {'https://apps.razer.com'+p+'service-worker.js' for p in ('/synapse/chroma-studio/','/rz-app-menu/','/synapse/lighting-engine/','/synapse/chroma-connect/','/chroma-app/sensa-hd/')}


NATALIE_WORKER = 'https://apps.razer.com/natalie/service-worker.js'


THX_VIDEO = 'https://app-assets.razer.com/sophie/thx-spatial-audio-demo-video.webm'


WORKER_SEEDS.add(NATALIE_WORKER)


PROFILE_MIGRATION = 'https://apps.razer.com/profile-migration/'


PROFILE_MIGRATION_WORKER = PROFILE_MIGRATION + 'service-worker.js'


PROFILE_MIGRATION_SHA256 = 'cf2ccf2ed1792e0943752461516d001c071247049ca4b00e77bb1e812c017143'


PUBLIC_NAVIGATION_ALIASES = {
    'https://apps.razer.com/chroma-app/settings/?source=chroma-app': ('https://apps.razer.com/chroma-app/settings/', SETTINGS_HTML_SHA256),
    PROFILE_MIGRATION + '?app=chroma-app': (PROFILE_MIGRATION, PROFILE_MIGRATION_SHA256),
}


WORKER_SEEDS.add(PROFILE_MIGRATION_WORKER)


OBSERVED_STATIC_HASHES.update({
    PROFILE_MIGRATION: PROFILE_MIGRATION_SHA256,
    PROFILE_MIGRATION_WORKER: '4961c7cc8ec78968cfc51d36ee2b0e3932b6b380c310402e24e875bc0670a837',
    PROFILE_MIGRATION + 'manifest.json': 'f82971c104ad52b1d818e7ce096f99f47fe6ff5c508a08aa5934da7dc71ed8b6',
})


OBSERVED_STATIC_HASHES.update({'https://app-assets.razer.com/sophie/thx-spatial-audio-demo-video.webm': 'd671009154382696546500c81931dd213eebc0429fa9187a73b4fc1cefa9aeb4', 'https://apps.razer.com/natalie/manifest.json': 'cefb2c380644c37431c7c292c98d1efda7d26a288c223b7508261d75f7da7192', 'https://apps.razer.com/natalie/productCategoryIcon.ico': '7b16f4905b514fa8183d6aab94334c092c6de0c87c1d170f5b9151109f4dac2b', 'https://apps.razer.com/natalie/service-worker.js': 'b69d5d1650c2f544365196788203ffa5c32638bc6b0c608463d934c59bf3d3dd', 'https://apps.razer.com/natalie/static/css/main.fb527a4d.chunk.css': '509e36a1c887d53a4eac8fa22bf30c8db05c205d53e5bf73f0f975c1143b9709', 'https://apps.razer.com/natalie/static/js/2.a33344b0.chunk.js': '2b6097c95d9a384aa1ff7853bab300e2690354124121292c89c7c6223f1f076f', 'https://apps.razer.com/natalie/static/js/main.35e04e8c.chunk.js': '80d936b512f4e1c012ee2b1ae6cd422c538772956627224540456e1990a36ef8'})


GMS_PROXY = 'https://apps.razer.com/synapse/gms-proxy/'


GMS_PROXY_WORKER = GMS_PROXY + 'service-worker.js'


WORKER_SEEDS.add(GMS_PROXY_WORKER)


GMS_OBSERVED_HASHES = {
    'https://apps.razer.com/synapse/gms-proxy/service-worker.js': '0479cd221c369f753eb83f16f3e6054c46ea76a84210c6efc8e3e06ff5cc3638',
    'https://apps.razer.com/chroma-app/dashboard/manifest.json': '4480ff600b3d7519c5a37bdb565c61cc59d7a620637b0f684fd325b4bbaf9ccb',
    'https://apps.razer.com/synapse/dashboard/AvailableDevices.json': '5b905dc2f3de21d56ad9bdebb7a6c8fd98ecd17c198ab5e7bb71f5ae5e920fe4',
    'https://apps.razer.com/synapse/dashboard/Windows10Devices.json': 'ec5364cf7245af813be3589e2435084d0a215b1db67cffdc505079f561d62086',
    'https://apps.razer.com/synapse/dashboard/Synapse2Devices.json': '89eeea48a23b9bfd9b8df9dc41fa7514e21171d848dc1fa3138dfee636ad2a36',
    'https://apps.razer.com/synapse/dashboard/XboxHeadsets.json': 'ddf9a219639c74fbebef0bcfcccc2d3597e719de3c6880f34d3d948c65dc3cc5',
    'https://apps.razer.com/synapse/dashboard/XboxDevices.json': '5eb5b767af17780bc1c7c95a55b7eef79ab5309b897fb3886dd3306807da3833',
    'https://apps.razer.com/synapse/dashboard/inDevelopmentDevices.json': '4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945',
}


OBSERVED_STATIC_HASHES.update(GMS_OBSERVED_HASHES)


FEEDBACK_WORKER = 'https://apps.razer.com/feedback/service-worker.js'


INTRODUCTION_TOUR_WORKER = 'https://apps.razer.com/chroma-app/introduction-tour/service-worker.js'


WORKER_SEEDS.update({FEEDBACK_WORKER, INTRODUCTION_TOUR_WORKER})


TOUR_OBSERVED_HASHES = {'https://apps.razer.com/feedback/': '4860bc8a1311cdce4c0e8170be910aa56013e841fa5eccc730def696836563ae', 'https://apps.razer.com/feedback/service-worker.js': '73784c0f4378f68596069632c5eaf8f7df5e1931b95ced56f0d2ca16b9299b0f', 'https://apps.razer.com/feedback/manifest.json': 'e3e6677880c489de6a41638da4da903ca079570fc442b3e554de85edc7709402', 'https://apps.razer.com/chroma-app/introduction-tour/': 'b642b78e832dfb324a5a14592b362a634a49fcb4ac2aa0acf2037185b95b9cb4', 'https://apps.razer.com/chroma-app/introduction-tour/service-worker.js': 'b93d0509cf7a6499aec60fe564f2bc21d6a7b9a61f254325db37a6ef472010f5', 'https://apps.razer.com/chroma-app/introduction-tour/manifest.json': 'c34b846a655ae3adcb389c445a8f8abc8a4aff1242eab477a080dd0aaa0efb72'}


RELEASE_NOTE_HASHES = {'https://app-assets.razer.com/release-notes/synapse/modules/philips-hue/1.0.0.0/en.json': 'a87e6857edaba919202bca7586ef610051d968451c5f559ad755ed9408957f18', 'https://app-assets.razer.com/release-notes/synapse/modules/chroma-connect/1.0.0.0/en.json': '2772dd6ec574f23ca44140a5acd26a07a55cc02c986e41384869235c0c7d3ae0', 'https://app-assets.razer.com/release-notes/synapse/modules/chroma-studio/1.0.0.0/en.json': 'b16f14a5b3e23aee7593113efe073ed44a5acf1cf55c5aea2d591e05caba0dee', 'https://app-assets.razer.com/release-notes/synapse/modules/audio-visualizer/1.0.0.0/en.json': '1db63dd115622f51f1fc007f4641c88aef95cac748768c8b71dcc6108702b0cd'}


OBSERVED_STATIC_HASHES.update(TOUR_OBSERVED_HASHES)


PUBLIC_NAVIGATION_ALIASES.update({
    'https://apps.razer.com/feedback/?app=chroma-app&path=/chroma-app/settings/': ('https://apps.razer.com/feedback/', TOUR_OBSERVED_HASHES['https://apps.razer.com/feedback/']),
    'https://apps.razer.com/feedback/?app=chroma-app&path=/chroma-app/dashboard/': ('https://apps.razer.com/feedback/', TOUR_OBSERVED_HASHES['https://apps.razer.com/feedback/']),
})


SYNAPSE_SETTINGS = 'https://apps.razer.com/synapse/settings/'


WORKER_SEEDS.add(SYNAPSE_SETTINGS + 'service-worker.js')


OBSERVED_STATIC_HASHES.update({
    SYNAPSE_SETTINGS: 'a244323237a40dc9da347bab1ca0a7f25070fb9ba67d779c8bf5bfed774ebadd',
    SYNAPSE_SETTINGS + 'service-worker.js': '8c59313ff965a0a4c17b2916a405e817db99cd9e089385e68db9a75f4fb09b98',
    SYNAPSE_SETTINGS + 'manifest.json': '78359ea87e65126ce001a5b03baa65b012dbbabc01af8e5aa1ad241f79fee01c',
})


PUBLIC_NAVIGATION_ALIASES['https://apps.razer.com/feedback/?app=synapse&path=%2Frz-user-profile-menu%2F'] = ('https://apps.razer.com/feedback/', TOUR_OBSERVED_HASHES['https://apps.razer.com/feedback/'])


OBSERVED_STATIC_HASHES.update(RELEASE_NOTE_HASHES)


STATIC_DISCOVERED.add('https://apps.razer.com/natalie/')


STATIC_DISCOVERED.update(WORKER_SEEDS)


STATIC_DISCOVERED.update(OBSERVED_STATIC_HASHES)


APP_STATIC.update({'.webm','.eot','.gif'})


APP_MIME['.eot'] = {'application/vnd.ms-fontobject','application/octet-stream'}


APP_MIME['.webm'] = {'video/webm'}


WORKER_INVENTORIES = {}


STATIC_DISCOVERED.update(['https://apps.razer.com/synapse/lighting-engine/manifest/Sensa/AudioHaptic.json', 'https://apps.razer.com/synapse/lighting-engine/manifest/Sensa/ImmersiveGameProfiles.json', 'https://apps.razer.com/synapse/lighting-engine/manifest/DeviceManifest_678_0.json', 'https://apps.razer.com/synapse/lighting-engine/manifest/DeviceManifest_170_0.json'])


HAPTIC_HASHES = {}


STATIC_ROOTS += ('/synapse/products/769/ui/', '/synapse/products/769/mw/')


STATIC_KNOWN['https://apps.razer.com/synapse/products/769/mw/index.html'] = ('11e098495b22bb81f2946c02334be63aa5d08768354bdbdc4149dc1e4ebc79cb', 4486, {'Content-Type': 'text/html'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/products/769/mw/index.html')


STATIC_KNOWN['https://apps.razer.com/synapse/products/769/mw/service-worker.js'] = ('021947d861bdc021d3d69c1002548a7a7403bd13063db04a58c8cf234c4e9205', 35642, {'Content-Type': 'text/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/products/769/mw/service-worker.js')


STATIC_KNOWN['https://apps.razer.com/synapse/products/769/ui/index.html'] = ('ffae9046b7adfd9d00e3ed16707ef2a020d5a843937d56c23a5b3166bff3fc6a', 3802, {'Content-Type': 'text/html'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/products/769/ui/index.html')


STATIC_KNOWN['https://apps.razer.com/synapse/products/769/ui/service-worker.js'] = ('42b92b83a23f85170f7882bad4081a374e476719d38495205c127426a2861997', 55599, {'Content-Type': 'text/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/products/769/ui/service-worker.js')


PUBLIC_NAVIGATION_ALIASES['https://apps.razer.com/synapse/products/769/ui/index.html?containerId=philips-hue'] = ('https://apps.razer.com/synapse/products/769/ui/index.html', 'ffae9046b7adfd9d00e3ed16707ef2a020d5a843937d56c23a5b3166bff3fc6a')


PUBLIC_NAVIGATION_ALIASES['https://apps.razer.com/synapse/products/769/ui/'] = ('https://apps.razer.com/synapse/products/769/ui/index.html', 'ffae9046b7adfd9d00e3ed16707ef2a020d5a843937d56c23a5b3166bff3fc6a')


ORIGIN_REVISION_ALIASES['https://apps.razer.com/synapse/products/769/ui/index.html?__WB_REVISION__=8dfc2586b311a27b91993f6eb9d5aeda'] = 'ffae9046b7adfd9d00e3ed16707ef2a020d5a843937d56c23a5b3166bff3fc6a'


PUBLIC_NAVIGATION_ALIASES['https://apps.razer.com/synapse/products/769/mw/index.html?containerId=philips-hue'] = ('https://apps.razer.com/synapse/products/769/mw/index.html', '11e098495b22bb81f2946c02334be63aa5d08768354bdbdc4149dc1e4ebc79cb')


PUBLIC_NAVIGATION_ALIASES['https://apps.razer.com/synapse/products/769/mw/'] = ('https://apps.razer.com/synapse/products/769/mw/index.html', '11e098495b22bb81f2946c02334be63aa5d08768354bdbdc4149dc1e4ebc79cb')


ORIGIN_REVISION_ALIASES['https://apps.razer.com/synapse/products/769/mw/index.html?__WB_REVISION__=31f1edeeeace9da5766269eed506e9af'] = '11e098495b22bb81f2946c02334be63aa5d08768354bdbdc4149dc1e4ebc79cb'


def optional_metadata(url):
    return isinstance(url,str) and (url in {CHROMA_STUDIO_METADATA, CHROMA_AUDIO_METADATA, CHROMA_CONNECT_METADATA} or bool(re.fullmatch(re.escape(OPTIONAL_PREFIX)+r'[a-z0-9][a-z0-9-]{0,63}\.json',url)))


def resource_limit(url):
    if url in FILTER_INDEX_URLS: return FILTER_INDEX_LIMIT
    return 256*1024*1024 if url in HAPTIC_HASHES else APP_MAX


STATIC_ROOTS += ('/synapse/introduction-tour/', '/synapse/macro/', '/synapse/products/170/mw/', '/synapse/products/170/ui/', '/synapse/products/678/mw/', '/synapse/products/678/ui/', '/synapse/profiles/')


HUNTSMAN_V3_PRO_LIGHTING_MANIFEST = 'https://apps.razer.com/synapse/products/678/mw/lighting-manifests/DeviceManifest_678_0.json'


STATIC_SEEDS.add(HUNTSMAN_V3_PRO_LIGHTING_MANIFEST)


STATIC_DISCOVERED.add(HUNTSMAN_V3_PRO_LIGHTING_MANIFEST)


STATIC_KNOWN['https://apps.razer.com/synapse/dashboard/manifest.json'] = ('1c176516ebc252493eb97f402ef6bdd9cfdac335ca2bca8a3a7531566d4e9927', 2673, {'Content-Type': 'application/json'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/dashboard/manifest.json')


STATIC_KNOWN['https://apps.razer.com/synapse/introduction-tour/index.html'] = ('b642b78e832dfb324a5a14592b362a634a49fcb4ac2aa0acf2037185b95b9cb4', 3706, {'Content-Type': 'text/html'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/introduction-tour/index.html')


STATIC_KNOWN['https://apps.razer.com/synapse/introduction-tour/service-worker.js'] = ('b93d0509cf7a6499aec60fe564f2bc21d6a7b9a61f254325db37a6ef472010f5', 51993, {'Content-Type': 'text/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/introduction-tour/service-worker.js')


STATIC_KNOWN['https://apps.razer.com/synapse/macro/index.html'] = ('371ccb104f0e64df867fe967806cd988b807c67f004e920eccea27a021721616', 5052, {'Content-Type': 'text/html'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/macro/index.html')


STATIC_KNOWN['https://apps.razer.com/synapse/macro/service-worker.js'] = ('d2612aa18a213e82d09756548234d3655feb64315131208e76a964bb638708ed', 48128, {'Content-Type': 'text/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/macro/service-worker.js')


STATIC_KNOWN['https://apps.razer.com/synapse/macro/static/css/view-macro.16f5f3ed.chunk.css'] = ('4f90978a4ef428957268da5b7a8b452fdd6d50cf1cdb4fada4db0f703206867f', 35610, {'Content-Type': 'text/css'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/macro/static/css/view-macro.16f5f3ed.chunk.css')


STATIC_KNOWN['https://apps.razer.com/synapse/macro/static/js/442.c7c8be50.chunk.js'] = ('39cc19e8cc1bd18807abea4e0b88222855a7e31b88c0cc2db3851d4b8e8df703', 1013, {'Content-Type': 'text/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/macro/static/js/442.c7c8be50.chunk.js')


STATIC_KNOWN['https://apps.razer.com/synapse/macro/static/js/857.159e0a1f.chunk.js'] = ('3b72ffcc852528df8a49c87fd543747d6e845bbf392cc35b9185845e16f170c1', 67573, {'Content-Type': 'text/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/macro/static/js/857.159e0a1f.chunk.js')


STATIC_KNOWN['https://apps.razer.com/synapse/macro/static/js/view-macro.8dd26c80.chunk.js'] = ('5cd3f177d8a0681a0843df2e642b98f14e29c0daae8c066cd4272e021d45b2ae', 152612, {'Content-Type': 'text/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/macro/static/js/view-macro.8dd26c80.chunk.js')


STATIC_KNOWN['https://apps.razer.com/synapse/products/170/mw/index.html'] = ('23477f96348596d27eb869bd505b62872bb281ed08cdf37bedaa2aafdcdd7041', 4275, {'Content-Type': 'text/html'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/products/170/mw/index.html')


STATIC_KNOWN['https://apps.razer.com/synapse/products/170/mw/service-worker.js'] = ('16cd55c222656037ab42073a40416ca9d746e29461f55a5858ecbc601a84e25c', 35916, {'Content-Type': 'text/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/products/170/mw/service-worker.js')


STATIC_KNOWN['https://apps.razer.com/synapse/products/170/ui/index.html'] = ('82a80012a93a6ec121ed218409c022ece79dfe8a054a1f26e6a5e63456a1fc30', 5065, {'Content-Type': 'text/html'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/products/170/ui/index.html')


STATIC_KNOWN['https://apps.razer.com/synapse/products/170/ui/service-worker.js'] = ('01a1ee8c90ae7221eb9bf206edce5dd0c92d31b2abb602b6a61282fe881fe45e', 65572, {'Content-Type': 'text/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/products/170/ui/service-worker.js')


STATIC_KNOWN['https://apps.razer.com/synapse/products/678/mw/index.html'] = ('3100d672fbbe5170dddc7dbd66d1d584119f53b6afd1d629dd0b1d2a32546d92', 4286, {'Content-Type': 'text/html'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/products/678/mw/index.html')


STATIC_KNOWN['https://apps.razer.com/synapse/products/678/mw/service-worker.js'] = ('9503938bf2f2302868ea9a1d29438291a8c072d89d70a6926187760fbed2396a', 34196, {'Content-Type': 'text/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/products/678/mw/service-worker.js')


STATIC_KNOWN['https://apps.razer.com/synapse/products/678/ui/index.html'] = ('be9029ef95d2aa565028f1d533adb939e5f3216e7b00e9c69577877c5039f833', 4950, {'Content-Type': 'text/html'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/products/678/ui/index.html')


STATIC_KNOWN['https://apps.razer.com/synapse/products/678/ui/service-worker.js'] = ('809315ee97381c8d63d8cf7778066262f42fb2cc54f570c01e3b304d1e0cf86b', 71008, {'Content-Type': 'text/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/products/678/ui/service-worker.js')


STATIC_KNOWN['https://apps.razer.com/synapse/profiles/index.html'] = ('437960a179c7d3b5a8d1a93a3bbc8a0b23f36a23caa31f326cc5f387fc7e1480', 4590, {'Content-Type': 'text/html'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/profiles/index.html')


STATIC_KNOWN['https://apps.razer.com/synapse/profiles/service-worker.js'] = ('351ec741304c74e93602f2e625edc28d5192a1d6639ac57ca4c91a6fd61c591a', 56133, {'Content-Type': 'text/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/profiles/service-worker.js')


PUBLIC_NAVIGATION_ALIASES['https://apps.razer.com/synapse/introduction-tour/'] = ('https://apps.razer.com/synapse/introduction-tour/index.html', 'b642b78e832dfb324a5a14592b362a634a49fcb4ac2aa0acf2037185b95b9cb4')


ORIGIN_REVISION_ALIASES['https://apps.razer.com/synapse/introduction-tour/index.html?__WB_REVISION__=176f34255432d4bccfff803ba32c8308'] = 'b642b78e832dfb324a5a14592b362a634a49fcb4ac2aa0acf2037185b95b9cb4'


PUBLIC_NAVIGATION_ALIASES['https://apps.razer.com/synapse/macro/'] = ('https://apps.razer.com/synapse/macro/index.html', '371ccb104f0e64df867fe967806cd988b807c67f004e920eccea27a021721616')


ORIGIN_REVISION_ALIASES['https://apps.razer.com/synapse/macro/index.html?__WB_REVISION__=cedb274c3513ff7add2aa62be9423245'] = '371ccb104f0e64df867fe967806cd988b807c67f004e920eccea27a021721616'


PUBLIC_NAVIGATION_ALIASES['https://apps.razer.com/synapse/products/170/mw/'] = ('https://apps.razer.com/synapse/products/170/mw/index.html', '23477f96348596d27eb869bd505b62872bb281ed08cdf37bedaa2aafdcdd7041')


ORIGIN_REVISION_ALIASES['https://apps.razer.com/synapse/products/170/mw/index.html?__WB_REVISION__=1a8a340714d4c6063afdd0568a91946e'] = '23477f96348596d27eb869bd505b62872bb281ed08cdf37bedaa2aafdcdd7041'


PUBLIC_NAVIGATION_ALIASES['https://apps.razer.com/synapse/products/170/ui/'] = ('https://apps.razer.com/synapse/products/170/ui/index.html', '82a80012a93a6ec121ed218409c022ece79dfe8a054a1f26e6a5e63456a1fc30')


ORIGIN_REVISION_ALIASES['https://apps.razer.com/synapse/products/170/ui/index.html?__WB_REVISION__=4415b316ba14c954d4d366a18dc9604f'] = '82a80012a93a6ec121ed218409c022ece79dfe8a054a1f26e6a5e63456a1fc30'


PUBLIC_NAVIGATION_ALIASES['https://apps.razer.com/synapse/products/678/mw/'] = ('https://apps.razer.com/synapse/products/678/mw/index.html', '3100d672fbbe5170dddc7dbd66d1d584119f53b6afd1d629dd0b1d2a32546d92')


ORIGIN_REVISION_ALIASES['https://apps.razer.com/synapse/products/678/mw/index.html?__WB_REVISION__=ada831ae878b3534de934c05ef0ec686'] = '3100d672fbbe5170dddc7dbd66d1d584119f53b6afd1d629dd0b1d2a32546d92'


PUBLIC_NAVIGATION_ALIASES['https://apps.razer.com/synapse/products/678/ui/'] = ('https://apps.razer.com/synapse/products/678/ui/index.html', 'be9029ef95d2aa565028f1d533adb939e5f3216e7b00e9c69577877c5039f833')


ORIGIN_REVISION_ALIASES['https://apps.razer.com/synapse/products/678/ui/index.html?__WB_REVISION__=40b7d6f4115751a0f8feef4b34d0f755'] = 'be9029ef95d2aa565028f1d533adb939e5f3216e7b00e9c69577877c5039f833'


PUBLIC_NAVIGATION_ALIASES['https://apps.razer.com/synapse/profiles/'] = ('https://apps.razer.com/synapse/profiles/index.html', '437960a179c7d3b5a8d1a93a3bbc8a0b23f36a23caa31f326cc5f387fc7e1480')


ORIGIN_REVISION_ALIASES['https://apps.razer.com/synapse/profiles/index.html?__WB_REVISION__=1227be287da0ad459aac8a3558822b1c'] = '437960a179c7d3b5a8d1a93a3bbc8a0b23f36a23caa31f326cc5f387fc7e1480'


STATIC_DISCOVERED.update({ 'https://apps.razer.com/synapse/products/678/ui/static/media/' + name for name in ('Actuation.28db05a7.gif', 'LowProfileActuation.e86e6ea4.gif', 'MagneticActuation.56318359.gif', 'rapid-trigger-tooltip-slider.dd8b9d2c.gif') })


APP_MIME['.gif'] = {'image/gif'}




STATIC_KNOWN['https://apps.razer.com/synapse/alexa/index.html'] = ('db5fc2b645e20a7dcb5c8385015c2eb53088e61424a259a871ce14878b1940d5', 4404, {'Content-Type': 'text/html'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/alexa/index.html')


STATIC_KNOWN['https://apps.razer.com/synapse/alexa/manifest.json'] = ('6727ecfc0adc4ab147d1e1bb49ad60fcfd690f4aaaf0b065d0ff00d424d8eda8', 1443, {'Content-Type': 'application/json'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/alexa/manifest.json')


STATIC_KNOWN['https://apps.razer.com/synapse/alexa/service-worker.js'] = ('b07bbed57dd6d9d673cd5ec8adcc3929af5a19071b3f07d72d55e01b2dfb60b1', 33516, {'Content-Type': 'text/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/alexa/service-worker.js')


STATIC_KNOWN['https://apps.razer.com/synapse/alexa/static/css/main.e8d01ff6.css'] = ('871ed553d15bba107c50efc9e8df4e2dbab73940bfdf0e69657c1e1051e79fae', 97829, {'Content-Type': 'text/css'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/alexa/static/css/main.e8d01ff6.css')


STATIC_KNOWN['https://apps.razer.com/synapse/alexa/static/js/main.a48b3fba.js'] = ('2c7adb21511a2a5ad28532d7ddbf2e68f8efb2651d092cbbfd5f4131e8dcc754', 734042, {'Content-Type': 'text/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/alexa/static/js/main.a48b3fba.js')


STATIC_KNOWN['https://apps.razer.com/synapse/alexa/static/media/cover-placeholder.c5d354c7.avif'] = ('2d88c8dd9fd414f9f264d5924d063591dae9ec04e660f914229739a00431db97', 9388, {'Content-Type': 'image/avif'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/alexa/static/media/cover-placeholder.c5d354c7.avif')


STATIC_KNOWN['https://apps.razer.com/synapse/alexa-services/index.html'] = ('b852dc519e4a09e109bae843e36c94c3912a6c702f76d0b439b6e52af184d276', 484, {'Content-Type': 'text/html'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/alexa-services/index.html')


STATIC_KNOWN['https://apps.razer.com/synapse/alexa-services/manifest.json'] = ('af8c2091147dac7356d85b95cb42561b035a64b5862bc5a8fba64f579dd918aa', 1479, {'Content-Type': 'application/json'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/alexa-services/manifest.json')


STATIC_KNOWN['https://apps.razer.com/synapse/alexa-services/service-worker.js'] = ('8a6874853c6563f6b9b12ac8266d7901a9f21fe2f3f14ddc6e9cd33aa240061d', 45576, {'Content-Type': 'text/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/synapse/alexa-services/service-worker.js')


PUBLIC_NAVIGATION_ALIASES['https://apps.razer.com/synapse/alexa/'] = ('https://apps.razer.com/synapse/alexa/index.html', 'db5fc2b645e20a7dcb5c8385015c2eb53088e61424a259a871ce14878b1940d5')


PUBLIC_NAVIGATION_ALIASES['https://apps.razer.com/synapse/alexa-services/'] = ('https://apps.razer.com/synapse/alexa-services/index.html', 'b852dc519e4a09e109bae843e36c94c3912a6c702f76d0b439b6e52af184d276')


ORIGIN_REVISION_ALIASES['https://apps.razer.com/synapse/alexa/index.html?__WB_REVISION__=5feb84affb1ae6d8b303e097855ba369'] = 'db5fc2b645e20a7dcb5c8385015c2eb53088e61424a259a871ce14878b1940d5'


EMPTY_RESOURCE_MANIFESTS.add('https://apps.razer.com/synapse/alexa/manifests/manifest-1.0.0.json')


ALISHA_MAP = 'https://apps.razer.com/alisha/workers/compiled-background-worker.js.map'


STATIC_DISCOVERED.update({ALISHA_MAP, 'https://apps.razer.com/alisha/static/media/lets-goooo-100x100.6f612290.gif', 'https://apps.razer.com/alisha/images/William2.gif', 'https://apps.razer.com/alisha/images/test.gif'})


STATIC_ROOTS += ('/alisha/',)


OPTIONAL_ROOTS += ('/alisha/',)


STATIC_KNOWN['https://apps.razer.com/alisha/favicon.ico'] = ('c0d46455a86a3f9b6e57f1cb3150b51a447dd9ddac04f617982b8687c31ec8c9', 143062, {'Content-Type': 'image/vnd.microsoft.icon'})


STATIC_DISCOVERED.add('https://apps.razer.com/alisha/favicon.ico')


STATIC_KNOWN['https://apps.razer.com/alisha/index.html'] = ('ecbcd9e92739ad9128521bafb82ae02b72f6d00f56fbdce377aa214c1c109913', 3857, {'Content-Type': 'text/html'})


STATIC_DISCOVERED.add('https://apps.razer.com/alisha/index.html')


STATIC_KNOWN['https://apps.razer.com/alisha/manifest.json'] = ('9a36b77ebbf7082ca9f989c777f577584317227e4cda728240a6f607fac4d773', 842, {'Content-Type': 'application/json'})


STATIC_DISCOVERED.add('https://apps.razer.com/alisha/manifest.json')


STATIC_KNOWN['https://apps.razer.com/alisha/service-worker.js'] = ('5460eaa72da63a35fc5bfc45030461527eca0c9eb3e57321bbb50ba00aac1adb', 68278, {'Content-Type': 'text/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/alisha/service-worker.js')


STATIC_KNOWN['https://apps.razer.com/alisha/static/css/main.2ba74446.css'] = ('afe5044a872beb6150e3f96d5c8e1b5bc389c70c81cadbe8263aa3995d149b89', 109184, {'Content-Type': 'text/css'})


STATIC_DISCOVERED.add('https://apps.razer.com/alisha/static/css/main.2ba74446.css')


STATIC_KNOWN['https://apps.razer.com/alisha/static/js/main.67e15cc7.js'] = ('bd943a1e2018218210d355183e1210d1e7018a19701b0d15cbf40efde5acda36', 1071225, {'Content-Type': 'text/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/alisha/static/js/main.67e15cc7.js')


PUBLIC_NAVIGATION_ALIASES['https://apps.razer.com/alisha/'] = ('https://apps.razer.com/alisha/index.html', 'ecbcd9e92739ad9128521bafb82ae02b72f6d00f56fbdce377aa214c1c109913')


ORIGIN_REVISION_ALIASES['https://apps.razer.com/alisha/index.html?__WB_REVISION__=1446ffe381ecaa24ceda025974039782'] = 'ecbcd9e92739ad9128521bafb82ae02b72f6d00f56fbdce377aa214c1c109913'


STATIC_ROOTS += ('/sophie-lite/',)


SOPHIE_LITE_WORKER = 'https://apps.razer.com/sophie-lite/service-worker.js'


SOPHIE_LITE_PRECACHE = 'https://apps.razer.com/sophie-lite/precache-manifest.98a3e09c733b727eae2f604580705351.js'


STATIC_KNOWN['https://apps.razer.com/sophie-lite/favicon.ico'] = ('bd9ee51dfec9c2c0bc15f01c100ff51f431d06b0566a3c4b5d1111b018c859a9', 27942, {'Content-Type': 'image/x-icon'})


STATIC_DISCOVERED.add('https://apps.razer.com/sophie-lite/favicon.ico')


OBSERVED_STATIC_HASHES['https://apps.razer.com/sophie-lite/favicon.ico'] = 'bd9ee51dfec9c2c0bc15f01c100ff51f431d06b0566a3c4b5d1111b018c859a9'


STATIC_KNOWN['https://apps.razer.com/sophie-lite/index.html'] = ('6f9bf58a574166e4371c0ba7ff474c028369ea682a19f5e3f9708c907107f4d8', 2983, {'Content-Type': 'text/html'})


STATIC_DISCOVERED.add('https://apps.razer.com/sophie-lite/index.html')


OBSERVED_STATIC_HASHES['https://apps.razer.com/sophie-lite/index.html'] = '6f9bf58a574166e4371c0ba7ff474c028369ea682a19f5e3f9708c907107f4d8'


STATIC_KNOWN['https://apps.razer.com/sophie-lite/manifest.json'] = ('00a2b4ae78149c8bd2481cf5fa8aa9ff545e33cb8592aa09f9eaf05bbaee7480', 310, {'Content-Type': 'application/json'})


STATIC_DISCOVERED.add('https://apps.razer.com/sophie-lite/manifest.json')


OBSERVED_STATIC_HASHES['https://apps.razer.com/sophie-lite/manifest.json'] = '00a2b4ae78149c8bd2481cf5fa8aa9ff545e33cb8592aa09f9eaf05bbaee7480'


STATIC_KNOWN['https://apps.razer.com/sophie-lite/precache-manifest.98a3e09c733b727eae2f604580705351.js'] = ('00426bf3dd11d63951bd8865bb9b4c8ee0f4d2bc95c45acf60d94764e76977ec', 7981, {'Content-Type': 'application/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/sophie-lite/precache-manifest.98a3e09c733b727eae2f604580705351.js')


OBSERVED_STATIC_HASHES['https://apps.razer.com/sophie-lite/precache-manifest.98a3e09c733b727eae2f604580705351.js'] = '00426bf3dd11d63951bd8865bb9b4c8ee0f4d2bc95c45acf60d94764e76977ec'


STATIC_KNOWN['https://apps.razer.com/sophie-lite/service-worker.js'] = ('39c3e7bcbd71389b76c854ae93daa12cae57e5197d5395e32aaecf53268e7870', 1185, {'Content-Type': 'application/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/sophie-lite/service-worker.js')


OBSERVED_STATIC_HASHES['https://apps.razer.com/sophie-lite/service-worker.js'] = '39c3e7bcbd71389b76c854ae93daa12cae57e5197d5395e32aaecf53268e7870'


STATIC_KNOWN['https://apps.razer.com/sophie-lite/static/css/main.fe094892.chunk.css'] = ('dace1cbad73d770738f581ce587aafbae9c4a4429c3d41687fecde15973b4fed', 68540, {'Content-Type': 'text/css'})


STATIC_DISCOVERED.add('https://apps.razer.com/sophie-lite/static/css/main.fe094892.chunk.css')


OBSERVED_STATIC_HASHES['https://apps.razer.com/sophie-lite/static/css/main.fe094892.chunk.css'] = 'dace1cbad73d770738f581ce587aafbae9c4a4429c3d41687fecde15973b4fed'


STATIC_KNOWN['https://apps.razer.com/sophie-lite/static/js/2.0c77e20b.chunk.js'] = ('add368a3294c4ee7fa6f6d39f89809df7cf284d2ff9976069750b539a4e18823', 959169, {'Content-Type': 'application/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/sophie-lite/static/js/2.0c77e20b.chunk.js')


OBSERVED_STATIC_HASHES['https://apps.razer.com/sophie-lite/static/js/2.0c77e20b.chunk.js'] = 'add368a3294c4ee7fa6f6d39f89809df7cf284d2ff9976069750b539a4e18823'


STATIC_KNOWN['https://apps.razer.com/sophie-lite/static/js/main.bb22144c.chunk.js'] = ('64c0c5a02c543e398e7495026f7ca54b5e5b9e41f434de2129db9e978dd99aa7', 521290, {'Content-Type': 'application/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/sophie-lite/static/js/main.bb22144c.chunk.js')


OBSERVED_STATIC_HASHES['https://apps.razer.com/sophie-lite/static/js/main.bb22144c.chunk.js'] = '64c0c5a02c543e398e7495026f7ca54b5e5b9e41f434de2129db9e978dd99aa7'


STATIC_KNOWN['https://apps.razer.com/sophie-lite/static/js/runtime-main.fe71eb8a.js'] = ('57285e664313ba39f9f5f10fde96c60e02dcbb1eb35c78a257cfa566bb0f95c2', 1520, {'Content-Type': 'application/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/sophie-lite/static/js/runtime-main.fe71eb8a.js')


OBSERVED_STATIC_HASHES['https://apps.razer.com/sophie-lite/static/js/runtime-main.fe71eb8a.js'] = '57285e664313ba39f9f5f10fde96c60e02dcbb1eb35c78a257cfa566bb0f95c2'


PUBLIC_NAVIGATION_ALIASES['https://apps.razer.com/sophie-lite/'] = ('https://apps.razer.com/sophie-lite/index.html', '6f9bf58a574166e4371c0ba7ff474c028369ea682a19f5e3f9708c907107f4d8')


PUBLIC_NAVIGATION_ALIASES['https://apps.razer.com/sophie-lite/installer-manifest.json'] = ('https://apps.razer.com/sophie-lite/index.html', '6f9bf58a574166e4371c0ba7ff474c028369ea682a19f5e3f9708c907107f4d8')


ORIGIN_REVISION_ALIASES['https://apps.razer.com/sophie-lite/static/css/main.fe094892.chunk.css?__WB_REVISION__=ccf983427c417a1e3a2a'] = 'dace1cbad73d770738f581ce587aafbae9c4a4429c3d41687fecde15973b4fed'


ORIGIN_REVISION_ALIASES['https://apps.razer.com/sophie-lite/static/js/2.0c77e20b.chunk.js?__WB_REVISION__=bdd506903eb6b9cc4b79'] = 'add368a3294c4ee7fa6f6d39f89809df7cf284d2ff9976069750b539a4e18823'


ORIGIN_REVISION_ALIASES['https://apps.razer.com/sophie-lite/static/js/main.bb22144c.chunk.js?__WB_REVISION__=ccf983427c417a1e3a2a'] = '64c0c5a02c543e398e7495026f7ca54b5e5b9e41f434de2129db9e978dd99aa7'


ORIGIN_REVISION_ALIASES['https://apps.razer.com/sophie-lite/static/js/runtime-main.fe71eb8a.js?__WB_REVISION__=ffa5cc34d67c46eadc8e'] = '57285e664313ba39f9f5f10fde96c60e02dcbb1eb35c78a257cfa566bb0f95c2'


# THX: four exact short Workbox revisions returned HTTP 200 and matched
# the verified preserved base bytes in the original TLS audit.
# Keep their future discovery tied to the preserved precache declaration.
ORIGIN_REVISION_ALIASES['https://apps.razer.com/sophie/static/js/main.0dad7d2f.chunk.js?__WB_REVISION__=f4ed9359e7dfc1a0ebd8'] = '73f4776b2deb984b9c40537ee053a6c2587078d80d532be9aefaf4ea4cdef60c'
ORIGIN_REVISION_ALIASES['https://apps.razer.com/sophie/static/css/main.6b373df4.chunk.css?__WB_REVISION__=f4ed9359e7dfc1a0ebd8'] = '06bfc7216c19082cddd42695c86997c39d8e8d011d1a13ba5fcb263a90b3f793'
ORIGIN_REVISION_ALIASES['https://apps.razer.com/sophie/static/js/runtime-main.008ec9be.js?__WB_REVISION__=e74ec65044c39524003e'] = 'bcfe7a12e93c6d175956e5e6b7ba83969c054d635acb1132c045090fa95c55cf'
ORIGIN_REVISION_ALIASES['https://apps.razer.com/sophie/static/js/2.73c0ac19.chunk.js?__WB_REVISION__=8f6c88dabad3938e63d0'] = '5ea8c1af94065e8bc30ef51626497042c3d114f121aa627d453b59acfde47e80'


# Verified local declarations and independent public origin audit: both
# ordinary and revision GETs returned identical bytes, admitted MIME and MD5.
# Not startup STATIC_DISCOVERED or STATIC_REVISIONS: original inventory remains fixed.
THX_MEDIA_PINS = {
    'https://apps.razer.com/sophie/static/media/RazerF5.4a2217b3.eot': ('4a2217b351cacb9291713bc69b919d1f', 108436, '1d8c8fc7fd7c9dd4ed78d206192bde254ce79bc7456a249561e693887a4903c4'),
    'https://apps.razer.com/sophie/static/media/RazerF5Light.674cd4e9.eot': ('674cd4e917a08e309ede2e9c3bdce079', 106216, '80f0be157626b32f02f83e3137175f75d7dcb297d4544c408f84a28277816db6'),
    'https://apps.razer.com/sophie/static/media/RazerF5Thin.2a70fbc9.eot': ('2a70fbc9d34c442f12a99db0abebe31f', 100012, 'e91781168a4dc6831339c2c5ad4992199170222dc549f5afba61777043a687dd'),
    'https://apps.razer.com/sophie/static/media/user.8cad99d5.svg': ('8cad99d50fd33a78fbad4e93e0ebea68', 572, 'a3551eee0e7332bc0aac87d462e221b014d118f3d2132a61010881098f34e446'),
}

for _thx_url,(_thx_rev,_thx_size,_thx_sha) in THX_MEDIA_PINS.items():
    ORIGIN_REVISION_ALIASES[_thx_url+'?__WB_REVISION__='+_thx_rev]=_thx_sha


PUBLIC_SERVICE_DISCOVERY = {'https://discovery.razerapi.com/user/endpoints',
 'https://discovery.razerapi.com/user/endpoints?product=GameBooster2',
 'https://discovery.razerapi.com/user/endpoints?product=Sequoia'}


PUBLIC_SERVICE_DISCOVERY_HASHES = {'https://discovery.razerapi.com/user/endpoints': 'b20a63b475293232bec98732c12744a86de02ae258c7dee25250fbb475a35130', 'https://discovery.razerapi.com/user/endpoints?product=GameBooster2': '5b67e090b928e3cdc5aa3a108e13f94b70434b06fdf42bbfa398ffbd10ccb380', 'https://discovery.razerapi.com/user/endpoints?product=Sequoia': 'ab93abd93ae5552fae52cb8341e9ff2c35d6f1586d7b4c807bfe2e194c0835d9'}


BUNDLED_LAUNCHER_BASES = set()


BUNDLED_LAUNCHER_SCOPES = set()


BUNDLED_LAUNCHER_REVISIONS = {}


STATIC_KNOWN['https://apps.razer.com/alisha/workers/compiled-background-worker.js.map'] = ('f9174d0cec790b4ead4e6f74486c48239d56fcc0f7af9e2ea999d92faeefe75f', 370008, {'Content-Type': 'application/json'})


STATIC_DISCOVERED.add('https://apps.razer.com/alisha/workers/compiled-background-worker.js.map')


OBSERVED_STATIC_HASHES['https://apps.razer.com/alisha/workers/compiled-background-worker.js.map'] = 'f9174d0cec790b4ead4e6f74486c48239d56fcc0f7af9e2ea999d92faeefe75f'


STATIC_REVISIONS.setdefault('https://apps.razer.com/alisha/workers/compiled-background-worker.js.map', set()).add('7a53d1922960c92ceab7c820595cae4f')


STATIC_KNOWN['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/index.html'] = ('0596e6acb024c78685877fcba3b1d32a86d65e29220449e03caa8945a4a37875', 2957, {'Content-Type': 'text/html'})


STATIC_DISCOVERED.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/index.html')


OBSERVED_STATIC_HASHES['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/index.html'] = '0596e6acb024c78685877fcba3b1d32a86d65e29220449e03caa8945a4a37875'


STATIC_REVISIONS.setdefault('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/index.html', set()).add('647be2468456c593339f2d5e97d4a3d8')


BUNDLED_LAUNCHER_BASES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/index.html')


BUNDLED_LAUNCHER_SCOPES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/')


BUNDLED_LAUNCHER_REVISIONS['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/index.html?__WB_REVISION__=647be2468456c593339f2d5e97d4a3d8'] = '0596e6acb024c78685877fcba3b1d32a86d65e29220449e03caa8945a4a37875'


PUBLIC_NAVIGATION_ALIASES['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/'] = ('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/index.html', '0596e6acb024c78685877fcba3b1d32a86d65e29220449e03caa8945a4a37875')


STATIC_KNOWN['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/2.77df43ea.chunk.js.LICENSE.txt'] = ('c94e9354327640d922bdb0180c4bf04604c139f5dc0842fa585cf49ede7d239f', 1757, {'Content-Type': 'text/plain'})


STATIC_DISCOVERED.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/2.77df43ea.chunk.js.LICENSE.txt')


OBSERVED_STATIC_HASHES['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/2.77df43ea.chunk.js.LICENSE.txt'] = 'c94e9354327640d922bdb0180c4bf04604c139f5dc0842fa585cf49ede7d239f'


STATIC_REVISIONS.setdefault('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/2.77df43ea.chunk.js.LICENSE.txt', set()).add('2ea2265325792326bcc9c3c8b9f937d2')


BUNDLED_LAUNCHER_BASES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/2.77df43ea.chunk.js.LICENSE.txt')


BUNDLED_LAUNCHER_SCOPES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/')


BUNDLED_LAUNCHER_REVISIONS['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/2.77df43ea.chunk.js.LICENSE.txt?__WB_REVISION__=2ea2265325792326bcc9c3c8b9f937d2'] = 'c94e9354327640d922bdb0180c4bf04604c139f5dc0842fa585cf49ede7d239f'


STATIC_KNOWN['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/2.77df43ea.chunk.js'] = ('9ac5e52a1bcf1909d7749a05aa24c55a66a120d3a04ba3067714ea1f195c94e3', 730020, {'Content-Type': 'application/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/2.77df43ea.chunk.js')


OBSERVED_STATIC_HASHES['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/2.77df43ea.chunk.js'] = '9ac5e52a1bcf1909d7749a05aa24c55a66a120d3a04ba3067714ea1f195c94e3'


STATIC_REVISIONS.setdefault('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/2.77df43ea.chunk.js', set()).add('3cee0adc21a296432f80')


ORIGIN_REVISION_ALIASES['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/2.77df43ea.chunk.js?__WB_REVISION__=3cee0adc21a296432f80'] = '9ac5e52a1bcf1909d7749a05aa24c55a66a120d3a04ba3067714ea1f195c94e3'


BUNDLED_LAUNCHER_BASES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/2.77df43ea.chunk.js')


BUNDLED_LAUNCHER_SCOPES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/')


BUNDLED_LAUNCHER_REVISIONS['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/2.77df43ea.chunk.js?__WB_REVISION__=3cee0adc21a296432f80'] = '9ac5e52a1bcf1909d7749a05aa24c55a66a120d3a04ba3067714ea1f195c94e3'


STATIC_KNOWN['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/main.aefccdf3.chunk.js'] = ('00141b62b04bfad2a78faa278f41b95e87b5ad96b015a026c877fb243518f7d9', 225370, {'Content-Type': 'application/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/main.aefccdf3.chunk.js')


OBSERVED_STATIC_HASHES['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/main.aefccdf3.chunk.js'] = '00141b62b04bfad2a78faa278f41b95e87b5ad96b015a026c877fb243518f7d9'


STATIC_REVISIONS.setdefault('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/main.aefccdf3.chunk.js', set()).add('280cd03bdf2607dc7716')


ORIGIN_REVISION_ALIASES['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/main.aefccdf3.chunk.js?__WB_REVISION__=280cd03bdf2607dc7716'] = '00141b62b04bfad2a78faa278f41b95e87b5ad96b015a026c877fb243518f7d9'


BUNDLED_LAUNCHER_BASES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/main.aefccdf3.chunk.js')


BUNDLED_LAUNCHER_SCOPES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/')


BUNDLED_LAUNCHER_REVISIONS['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/main.aefccdf3.chunk.js?__WB_REVISION__=280cd03bdf2607dc7716'] = '00141b62b04bfad2a78faa278f41b95e87b5ad96b015a026c877fb243518f7d9'


STATIC_KNOWN['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/runtime-main.30f8607f.js'] = ('179fbe21a77d8ba41052e58bc9640a1bf3377f8622e3a3d7f17d21209cb0cb18', 1534, {'Content-Type': 'application/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/runtime-main.30f8607f.js')


OBSERVED_STATIC_HASHES['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/runtime-main.30f8607f.js'] = '179fbe21a77d8ba41052e58bc9640a1bf3377f8622e3a3d7f17d21209cb0cb18'


STATIC_REVISIONS.setdefault('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/runtime-main.30f8607f.js', set()).add('3b47d256067eeb8487b6')


ORIGIN_REVISION_ALIASES['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/runtime-main.30f8607f.js?__WB_REVISION__=3b47d256067eeb8487b6'] = '179fbe21a77d8ba41052e58bc9640a1bf3377f8622e3a3d7f17d21209cb0cb18'


BUNDLED_LAUNCHER_BASES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/runtime-main.30f8607f.js')


BUNDLED_LAUNCHER_SCOPES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/')


BUNDLED_LAUNCHER_REVISIONS['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/static/js/runtime-main.30f8607f.js?__WB_REVISION__=3b47d256067eeb8487b6'] = '179fbe21a77d8ba41052e58bc9640a1bf3377f8622e3a3d7f17d21209cb0cb18'


STATIC_KNOWN['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/index.html'] = ('0596e6acb024c78685877fcba3b1d32a86d65e29220449e03caa8945a4a37875', 2957, {'Content-Type': 'text/html'})


STATIC_DISCOVERED.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/index.html')


OBSERVED_STATIC_HASHES['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/index.html'] = '0596e6acb024c78685877fcba3b1d32a86d65e29220449e03caa8945a4a37875'


STATIC_REVISIONS.setdefault('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/index.html', set()).add('647be2468456c593339f2d5e97d4a3d8')


BUNDLED_LAUNCHER_BASES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/index.html')


BUNDLED_LAUNCHER_SCOPES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/')


BUNDLED_LAUNCHER_REVISIONS['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/index.html?__WB_REVISION__=647be2468456c593339f2d5e97d4a3d8'] = '0596e6acb024c78685877fcba3b1d32a86d65e29220449e03caa8945a4a37875'


PUBLIC_NAVIGATION_ALIASES['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/'] = ('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/index.html', '0596e6acb024c78685877fcba3b1d32a86d65e29220449e03caa8945a4a37875')


STATIC_KNOWN['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/2.77df43ea.chunk.js.LICENSE.txt'] = ('c94e9354327640d922bdb0180c4bf04604c139f5dc0842fa585cf49ede7d239f', 1757, {'Content-Type': 'text/plain'})


STATIC_DISCOVERED.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/2.77df43ea.chunk.js.LICENSE.txt')


OBSERVED_STATIC_HASHES['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/2.77df43ea.chunk.js.LICENSE.txt'] = 'c94e9354327640d922bdb0180c4bf04604c139f5dc0842fa585cf49ede7d239f'


STATIC_REVISIONS.setdefault('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/2.77df43ea.chunk.js.LICENSE.txt', set()).add('2ea2265325792326bcc9c3c8b9f937d2')


BUNDLED_LAUNCHER_BASES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/2.77df43ea.chunk.js.LICENSE.txt')


BUNDLED_LAUNCHER_SCOPES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/')


BUNDLED_LAUNCHER_REVISIONS['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/2.77df43ea.chunk.js.LICENSE.txt?__WB_REVISION__=2ea2265325792326bcc9c3c8b9f937d2'] = 'c94e9354327640d922bdb0180c4bf04604c139f5dc0842fa585cf49ede7d239f'


STATIC_KNOWN['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/2.77df43ea.chunk.js'] = ('9ac5e52a1bcf1909d7749a05aa24c55a66a120d3a04ba3067714ea1f195c94e3', 730020, {'Content-Type': 'application/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/2.77df43ea.chunk.js')


OBSERVED_STATIC_HASHES['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/2.77df43ea.chunk.js'] = '9ac5e52a1bcf1909d7749a05aa24c55a66a120d3a04ba3067714ea1f195c94e3'


STATIC_REVISIONS.setdefault('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/2.77df43ea.chunk.js', set()).add('3cee0adc21a296432f80')


ORIGIN_REVISION_ALIASES['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/2.77df43ea.chunk.js?__WB_REVISION__=3cee0adc21a296432f80'] = '9ac5e52a1bcf1909d7749a05aa24c55a66a120d3a04ba3067714ea1f195c94e3'


BUNDLED_LAUNCHER_BASES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/2.77df43ea.chunk.js')


BUNDLED_LAUNCHER_SCOPES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/')


BUNDLED_LAUNCHER_REVISIONS['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/2.77df43ea.chunk.js?__WB_REVISION__=3cee0adc21a296432f80'] = '9ac5e52a1bcf1909d7749a05aa24c55a66a120d3a04ba3067714ea1f195c94e3'


STATIC_KNOWN['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/main.aefccdf3.chunk.js'] = ('00141b62b04bfad2a78faa278f41b95e87b5ad96b015a026c877fb243518f7d9', 225370, {'Content-Type': 'application/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/main.aefccdf3.chunk.js')


OBSERVED_STATIC_HASHES['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/main.aefccdf3.chunk.js'] = '00141b62b04bfad2a78faa278f41b95e87b5ad96b015a026c877fb243518f7d9'


STATIC_REVISIONS.setdefault('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/main.aefccdf3.chunk.js', set()).add('280cd03bdf2607dc7716')


ORIGIN_REVISION_ALIASES['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/main.aefccdf3.chunk.js?__WB_REVISION__=280cd03bdf2607dc7716'] = '00141b62b04bfad2a78faa278f41b95e87b5ad96b015a026c877fb243518f7d9'


BUNDLED_LAUNCHER_BASES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/main.aefccdf3.chunk.js')


BUNDLED_LAUNCHER_SCOPES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/')


BUNDLED_LAUNCHER_REVISIONS['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/main.aefccdf3.chunk.js?__WB_REVISION__=280cd03bdf2607dc7716'] = '00141b62b04bfad2a78faa278f41b95e87b5ad96b015a026c877fb243518f7d9'


STATIC_KNOWN['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/runtime-main.30f8607f.js'] = ('179fbe21a77d8ba41052e58bc9640a1bf3377f8622e3a3d7f17d21209cb0cb18', 1534, {'Content-Type': 'application/javascript'})


STATIC_DISCOVERED.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/runtime-main.30f8607f.js')


OBSERVED_STATIC_HASHES['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/runtime-main.30f8607f.js'] = '179fbe21a77d8ba41052e58bc9640a1bf3377f8622e3a3d7f17d21209cb0cb18'


STATIC_REVISIONS.setdefault('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/runtime-main.30f8607f.js', set()).add('3b47d256067eeb8487b6')


ORIGIN_REVISION_ALIASES['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/runtime-main.30f8607f.js?__WB_REVISION__=3b47d256067eeb8487b6'] = '179fbe21a77d8ba41052e58bc9640a1bf3377f8622e3a3d7f17d21209cb0cb18'


BUNDLED_LAUNCHER_BASES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/runtime-main.30f8607f.js')


BUNDLED_LAUNCHER_SCOPES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/')


BUNDLED_LAUNCHER_REVISIONS['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/static/js/runtime-main.30f8607f.js?__WB_REVISION__=3b47d256067eeb8487b6'] = '179fbe21a77d8ba41052e58bc9640a1bf3377f8622e3a3d7f17d21209cb0cb18'


HISTORICAL_RESOURCE_SIZES = {'https://apps.razer.com/background-manager/installer-manifest.json': 402,
 'https://apps.razer.com/background-manager/manifest.json': 18439,
 'https://apps.razer.com/background-manager/sw.html': 658,
 'https://apps.razer.com/chroma-app/dashboard/installer-manifest.json': 578,
 'https://apps.razer.com/chroma-app/dashboard/manifest.json': 10757,
 'https://apps.razer.com/chroma-app/dashboard/service-worker.js': 81174,
 'https://apps.razer.com/chroma-app/dashboard/sw.html': 658,
 'https://apps.razer.com/chroma-app/sensa-hd/installer-manifest.json': 392,
 'https://apps.razer.com/chroma-app/sensa-hd/manifest.json': 1733,
 'https://apps.razer.com/chroma-app/sensa-hd/service-worker.js': 54263,
 'https://apps.razer.com/chroma-app/sensa-hd/sw.html': 658,
 'https://apps.razer.com/installer/manifest.json': 1130,
 'https://apps.razer.com/installer/sw.html': 658,
 'https://apps.razer.com/notification-manager/manifest.json': 980,
 'https://apps.razer.com/notification-manager/service-worker.js': 31067,
 'https://apps.razer.com/notification-manager/sw.html': 658,
 'https://apps.razer.com/rz-app-menu/manifest.json': 1225,
 'https://apps.razer.com/rz-app-menu/service-worker.js': 48231,
 'https://apps.razer.com/rz-app-menu/sw.html': 658,
 'https://apps.razer.com/rz-user-profile-menu/manifest.json': 1098,
 'https://apps.razer.com/rz-user-profile-menu/service-worker.js': 48329,
 'https://apps.razer.com/rz-user-profile-menu/sw.html': 658,
 'https://apps.razer.com/synapse/assets/html/sw-manager.html': 9551,
 'https://apps.razer.com/synapse/assets/js/sw-manager.js': 13595,
 'https://apps.razer.com/synapse/assets/js/sw.js': 16516,
 'https://apps.razer.com/synapse/audio-visualizer/installer-manifest.json': 405,
 'https://apps.razer.com/synapse/audio-visualizer/manifest.json': 1481,
 'https://apps.razer.com/synapse/audio-visualizer/service-worker.js': 44886,
 'https://apps.razer.com/synapse/audio-visualizer/sw.html': 658,
 'https://apps.razer.com/synapse/chroma-connect/installer-manifest.json': 401,
 'https://apps.razer.com/synapse/chroma-connect/manifest.json': 1610,
 'https://apps.razer.com/synapse/chroma-connect/service-worker.js': 46761,
 'https://apps.razer.com/synapse/chroma-connect/sw.html': 658,
 'https://apps.razer.com/synapse/chroma-studio/installer-manifest.json': 399,
 'https://apps.razer.com/synapse/chroma-studio/manifest.json': 1603,
 'https://apps.razer.com/synapse/chroma-studio/service-worker.js': 47216,
 'https://apps.razer.com/synapse/chroma-studio/sw.html': 658,
 'https://apps.razer.com/synapse/dashboard/AvailableDevices.json': 11047,
 'https://apps.razer.com/synapse/dashboard/installer-manifest.json': 733,
 'https://apps.razer.com/synapse/dashboard/manifest.json': 2673,
 'https://apps.razer.com/synapse/dashboard/service-worker.js': 71733,
 'https://apps.razer.com/synapse/dashboard/sw.html': 658,
 'https://apps.razer.com/synapse/gms-proxy/manifest.json': 954,
 'https://apps.razer.com/synapse/gms-proxy/service-worker.js': 29254,
 'https://apps.razer.com/synapse/gms-proxy/sw.html': 658,
 'https://apps.razer.com/synapse/lighting-engine/manifest.json': 1368,
 'https://apps.razer.com/synapse/lighting-engine/service-worker.js': 38814,
 'https://apps.razer.com/synapse/lighting-engine/sw.html': 658,
 'https://apps.razer.com/synapse/products/1313/mw/sw.html': 692,
 'https://apps.razer.com/systray/systrayv2/manifest.json': 1499,
 'https://apps.razer.com/systray/systrayv2/service-worker.js': 32944,
 'https://apps.razer.com/systray/systrayv2/sw.html': 658}


HISTORICAL_RESOURCE_HASHES = {'https://apps.razer.com/background-manager/sw.html': '66e42b4559464597824f9b8871d45036ecae9fce9cf02da39a1db75fff00f2f3',
 'https://apps.razer.com/chroma-app/dashboard/sw.html': '66e42b4559464597824f9b8871d45036ecae9fce9cf02da39a1db75fff00f2f3',
 'https://apps.razer.com/chroma-app/sensa-hd/sw.html': '66e42b4559464597824f9b8871d45036ecae9fce9cf02da39a1db75fff00f2f3',
 'https://apps.razer.com/installer/sw.html': '66e42b4559464597824f9b8871d45036ecae9fce9cf02da39a1db75fff00f2f3',
 'https://apps.razer.com/notification-manager/sw.html': '66e42b4559464597824f9b8871d45036ecae9fce9cf02da39a1db75fff00f2f3',
 'https://apps.razer.com/rz-app-menu/sw.html': '66e42b4559464597824f9b8871d45036ecae9fce9cf02da39a1db75fff00f2f3',
 'https://apps.razer.com/rz-user-profile-menu/sw.html': '66e42b4559464597824f9b8871d45036ecae9fce9cf02da39a1db75fff00f2f3',
 'https://apps.razer.com/synapse/assets/html/sw-manager.html': 'ea27e54b8b9728fb81a6d4acbd20db9ae0e919940362475eec95f3e7881acfa7',
 'https://apps.razer.com/synapse/assets/js/sw-manager.js': '29722eed41f0b5ff92d6a5a43aa905c320423bb48d1f9665e2de32ebfded706b',
 'https://apps.razer.com/synapse/assets/js/sw.js': 'ebc08db211bc880aa9fa4582a40fed4ea3ccd9b8741a70dd6de2f0eaa7c78e5b',
 'https://apps.razer.com/synapse/audio-visualizer/sw.html': '66e42b4559464597824f9b8871d45036ecae9fce9cf02da39a1db75fff00f2f3',
 'https://apps.razer.com/synapse/chroma-connect/sw.html': '66e42b4559464597824f9b8871d45036ecae9fce9cf02da39a1db75fff00f2f3',
 'https://apps.razer.com/synapse/chroma-studio/sw.html': '66e42b4559464597824f9b8871d45036ecae9fce9cf02da39a1db75fff00f2f3',
 'https://apps.razer.com/synapse/dashboard/AvailableDevices.json': '5b905dc2f3de21d56ad9bdebb7a6c8fd98ecd17c198ab5e7bb71f5ae5e920fe4',
 'https://apps.razer.com/synapse/dashboard/sw.html': '66e42b4559464597824f9b8871d45036ecae9fce9cf02da39a1db75fff00f2f3',
 'https://apps.razer.com/synapse/gms-proxy/sw.html': '66e42b4559464597824f9b8871d45036ecae9fce9cf02da39a1db75fff00f2f3',
 'https://apps.razer.com/synapse/lighting-engine/sw.html': '66e42b4559464597824f9b8871d45036ecae9fce9cf02da39a1db75fff00f2f3',
 'https://apps.razer.com/synapse/products/1313/mw/sw.html': 'a4a94cb149ccc6c8ff861437d548b4ed4ab71e6691c829d767aebacb324fe5b5',
 'https://apps.razer.com/systray/systrayv2/sw.html': '66e42b4559464597824f9b8871d45036ecae9fce9cf02da39a1db75fff00f2f3'}


APP_LAUNCHER_RESOURCES = {'https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/favicon.ico',
 'https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/manifest.json',
 'https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/precache-manifest.68c93aaf0f468c3b82d475f6981072a4.js',
 'https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/service-worker.js',
 'https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/favicon.ico',
 'https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/manifest.json',
 'https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/precache-manifest.68c93aaf0f468c3b82d475f6981072a4.js',
 'https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZKkcwZFQlKHhSKqAJEgUiRz/service-worker.js'}


ADDITIONAL_PUBLIC_RESOURCES = {'https://app-assets.razer.com/manifest/synapse/modules/alexa.json',
 'https://app-assets.razer.com/manifest/synapse/modules/audio-visualizer.json',
 'https://app-assets.razer.com/manifest/synapse/modules/available-modules.json',
 'https://app-assets.razer.com/manifest/synapse/modules/chroma-connect.json',
 'https://app-assets.razer.com/manifest/synapse/modules/chroma-studio.json',
 'https://app-assets.razer.com/manifest/synapse/modules/macro.json',
 'https://app-assets.razer.com/manifest/synapse/modules/nanoleaf.json',
 'https://app-assets.razer.com/manifest/synapse/modules/philips-hue.json',
 'https://apps.razer.com/alisha/synapseAssets.json',
 'https://apps.razer.com/synapse/assets/js/buffer@6.0.3/buffer.js',
 'https://apps.razer.com/synapse/assets/js/jszip/3.10.1/jszip.min.js',
 'https://apps.razer.com/synapse/assets/js/manifest.js',
 'https://apps.razer.com/synapse/assets/js/pkijs@3.0.15/pkijs.js',
 'https://apps.razer.com/synapse/assets/js/react-dom/18.2.0/umd/react-dom.production.min.js',
 'https://apps.razer.com/synapse/assets/js/react-redux/8.0.5/react-redux.min.js',
 'https://apps.razer.com/synapse/assets/js/react/18.2.0/umd/react.production.min.js',
 'https://apps.razer.com/synapse/assets/js/xml-js@1.6.11/xml-js.js'}


HISTORICAL_UNAVAILABLE_RESOURCES = {'https://apps.razer.com/background-manager/service-worker.js',
 'https://apps.razer.com/installer/installer-manifest.json',
 'https://apps.razer.com/installer/service-worker.js',
 'https://apps.razer.com/notification-manager/installer-manifest.json',
 'https://apps.razer.com/rz-app-menu/installer-manifest.json',
 'https://apps.razer.com/rz-user-profile-menu/installer-manifest.json',
 'https://apps.razer.com/synapse/assets/imgs/favicon/HUE_HUE.svg',
 'https://apps.razer.com/synapse/gms-proxy/installer-manifest.json',
 'https://apps.razer.com/synapse/lighting-engine/installer-manifest.json',
 'https://apps.razer.com/systray/systrayv2/installer-manifest.json'}




STATIC_DISCOVERED.update(HISTORICAL_RESOURCE_SIZES)


STATIC_DISCOVERED.update(APP_LAUNCHER_RESOURCES | ADDITIONAL_PUBLIC_RESOURCES)

# Observed public device paths are original-origin candidates, not verified upstream successes.
OBSERVED_DASHBOARD_769 = frozenset(
    'https://apps.razer.com/synapse/products/769/ui/769_0/PluginImages/769_0_0_dashboard'+scale+'.'+ext
    for scale in ('1x','3x') for ext in ('avif','png'))
OBSERVED_LIGHTING_170 = 'https://apps.razer.com/synapse/products/170/mw/lighting-manifests/DeviceManifest_170_0.json'
OBSERVED_DEVICE_RESOURCES = OBSERVED_DASHBOARD_769 | {OBSERVED_LIGHTING_170}
STATIC_DISCOVERED.update(OBSERVED_DEVICE_RESOURCES)

# Exact observed public resource misses. No aliases or guessed
# sibling documents: follow literal declarations in successfully acquired originals.
OBSERVED_TRAY_RESOURCES = frozenset(
    'https://'+APP_HOST+'/systray/'+side+'/'+name
    for side in ('left','right') for name in ('service-worker.js','manifest.json','favicon.ico'))
OBSERVED_SPLASH_ENTRY = 'https://'+APP_HOST+'/razer-id-splash-screen/'
OBSERVED_ALEXA_CARD = 'https://'+APP_HOST+'/synapse/alexa-card/'
# Preserve observed missing Alexa dependencies independently.
OBSERVED_ALEXA_DEPENDENCIES = frozenset(OBSERVED_ALEXA_CARD + name for name in (
    'service-worker.js',
    'static/media/thinking.bb8fb615b2be2d16eca1.gif',
    'static/media/speaking.ced03b13d27e5b2d5fbe.gif',
    'static/media/listening.9e99f74fc1b244c7dee1.gif'))
OBSERVED_UI_RESOURCES = OBSERVED_TRAY_RESOURCES | {OBSERVED_SPLASH_ENTRY, OBSERVED_ALEXA_CARD} | OBSERVED_ALEXA_DEPENDENCIES
OBSERVED_UI_ROOTS = ('/systray/left/','/systray/right/','/razer-id-splash-screen/','/synapse/alexa-card/')
STATIC_ROOTS += OBSERVED_UI_ROOTS
APP_PAGES.update((urlsplit(OBSERVED_SPLASH_ENTRY).path,urlsplit(OBSERVED_ALEXA_CARD).path))
STATIC_DISCOVERED.update(OBSERVED_UI_RESOURCES)


def observed_ui_scope(path):
    return next((root for root in OBSERVED_UI_ROOTS if path.startswith(root)),None)


def observed_ui_path_allowed(path):
    root=observed_ui_scope(path)
    if not root: return False
    tail=path[len(root):]
    if not tail: return root in ('/razer-id-splash-screen/','/synapse/alexa-card/')
    if re.search(r'(?i)(?:^|/)(?:api|auth|oauth|account|login|logout|session|token|user|profile|identity|callback|sso|credential|password|secret|deviceid|serial)(?:/|[._-]|$)',tail): return False
    if root=='/razer-id-splash-screen/':
        # Only static shell files; do not enroll arbitrary Razer ID routes.
        if tail not in ('index.html','manifest.json','asset-manifest.json','service-worker.js','sw.js','favicon.ico','favicon.svg') and not re.fullmatch(r'precache-manifest\.[0-9a-fA-F]{8,128}\.js',tail) and not tail.startswith(('static/','assets/')): return False
    return Path(tail).suffix.lower() in APP_STATIC - {'.jws'}



STATIC_SEEDS.update(HISTORICAL_RESOURCE_SIZES)


STATIC_SEEDS.update(APP_LAUNCHER_RESOURCES | ADDITIONAL_PUBLIC_RESOURCES)


STATIC_KNOWN['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/service-worker.js'] = ('7bebd361408778e2b0a1b552de8c2711ae36972ca740f26941c528f3f00109f6', 1185, {"Content-Type": 'application/javascript', "Cache-Control": "max-age=0, no-cache", "Pragma": "no-cache", "Surrogate-Control": "no-store"})


OBSERVED_STATIC_HASHES['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/service-worker.js'] = '7bebd361408778e2b0a1b552de8c2711ae36972ca740f26941c528f3f00109f6'


BUNDLED_LAUNCHER_BASES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/service-worker.js')


STATIC_KNOWN['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/precache-manifest.68c93aaf0f468c3b82d475f6981072a4.js'] = ('588837f81833e2b68e203f69faef564b66349d73ef402465b1768b8817f95d34', 564, {"Content-Type": 'application/javascript', "Cache-Control": "max-age=0, no-cache", "Pragma": "no-cache", "Surrogate-Control": "no-store"})


OBSERVED_STATIC_HASHES['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/precache-manifest.68c93aaf0f468c3b82d475f6981072a4.js'] = '588837f81833e2b68e203f69faef564b66349d73ef402465b1768b8817f95d34'


BUNDLED_LAUNCHER_BASES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/precache-manifest.68c93aaf0f468c3b82d475f6981072a4.js')


STATIC_KNOWN['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/manifest.json'] = ('5baf880e7962393f3710078c4bbd43c5d782e5b0e867ea20941b3597a251fdc8', 310, {"Content-Type": 'application/json', "Cache-Control": "max-age=0, no-cache", "Pragma": "no-cache", "Surrogate-Control": "no-store"})


OBSERVED_STATIC_HASHES['https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/manifest.json'] = '5baf880e7962393f3710078c4bbd43c5d782e5b0e867ea20941b3597a251fdc8'


BUNDLED_LAUNCHER_BASES.add('https://apps.razer.com/app-launcher/RzUiQiNlDnNMZ1NZ-HFhVAUiRz/manifest.json')


PUBLIC_LAUNCHER_APPS = {"7.1-surround-sound", "virtual-ring-light", "streamer-companion-app", "spatial-audio", "synapse", "chroma-app", "cortex"}


def private_device_url(url):
    """Detect explicit physical identifiers, not public model IDs or VID/PID."""
    try:
        p = urlsplit(url)
        path, query = p.path, p.query
        for _ in range(3):
            path, query = unquote(path), unquote(query)
        if re.search(r'(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', path + '?' + query):
            return True
        names = r'(?:device[-_]?id|device[-_]?guid|device[-_]?serial(?:[-_]?number)?|serial(?:[-_]?number)?|instance[-_]?id|hardware[-_]?instance[-_]?id|container[-_]?id|machine[-_]?id|hardware[-_]?id|hwid)'
        if re.search(r'(?i)(?:^|/)' + names + r'(?:/|=)', path):
            return True
        if re.search(r'(?i)(?:^|[&;])' + names + r'=', query):
            return True
        if re.search(r'(?i)(?:USB|HID|PCI)[\\#]VID_', path + '?' + query):
            return True
        return False
    except (ValueError, UnicodeError):
        return True


def static_base(url):
    if private_device_url(url): return None
    try:
        p = urlsplit(url)
        if p.scheme != 'https' or p.netloc != APP_HOST or p.fragment or len(url)>4096:
            return None
        path = unquote(p.path, errors='strict')
        if not path.startswith('/') or not re.fullmatch(r'/[A-Za-z0-9_./@+ -]+',path): return None
        if any(x in ('.','..') or not x for x in path.strip('/').split('/')): return None
        if '%' in p.path and quote(path,safe='/@+._-') != p.path: return None
        base = p._replace(query='').geturl()
        if observed_ui_scope(path) and not observed_ui_path_allowed(path): return None
        if path.startswith('/guest/') and base not in GUEST_SCOPED:
            return None
        if base not in STATIC_DISCOVERED:
            if not path.startswith(STATIC_ROOTS): return None
            if not (path in APP_PAGES or Path(path).suffix.lower() in APP_STATIC - {'.jws'}): return None
            if any(re.fullmatch(r'(?i)(api|auth|oauth|account|login|logout|session|token|user|profile|identity|callback|sso)',x) for x in path.split('/')): return None
        if p.query and (not re.fullmatch(r'__WB_REVISION__=[A-Fa-f0-9]{1,128}',p.query) or p.query.split('=',1)[1] not in STATIC_REVISIONS.get(base,set())): return None
        return p
    except (ValueError, UnicodeError): return None


UNDERSCORE_TIMESTAMP_PATHS = {'/synapse/dashboard/' + name for name in (
    'AvailableDevices.json', 'Windows10Devices.json', 'Synapse2Devices.json',
    'XboxHeadsets.json', 'XboxDevices.json', 'inDevelopmentDevices.json')}


T_TIMESTAMP_PATHS = {'/chroma-app/dashboard/manifest.json'}


TIMESTAMP_PATHS.add('/synapse/alexa-services/manifest.json')


SYNAPSE_DASHBOARD_MANIFEST_PATH = '/synapse/dashboard/manifest.json'


TIMESTAMP_PATHS.add(SYNAPSE_DASHBOARD_MANIFEST_PATH)


T_TIMESTAMP_PATHS.add(SYNAPSE_DASHBOARD_MANIFEST_PATH)


def timestamp_base(url):
    try:
        p = urlsplit(url)
        if p.scheme != 'https' or p.netloc != APP_HOST or p.fragment:
            return None
        base = p._replace(query='').geturl()
        if p.path == SYNAPSE_DASHBOARD_MANIFEST_PATH and (p.query == 'v=0.0.86' or re.fullmatch(r'timestamp=[0-9]{13}', p.query)):
            return base
        if re.fullmatch(r'_=[0-9]{13}', p.query):
            return base if p.path in UNDERSCORE_TIMESTAMP_PATHS else None
        if re.fullmatch(r't=[0-9]{13}', p.query):
            return base if p.path in T_TIMESTAMP_PATHS else None
        if not re.fullmatch(r'd=[0-9]{13}', p.query):
            return None
        # Origin-tested paths, plus validated installer manifest routes whose
        # timestamp generation is documented in the original installer JS.
        if p.path in TIMESTAMP_PATHS or managed_manifest(base):
            return base
    except ValueError:
        pass
    return None


def app_url(url):
    if url in FILTER_INDEX_URLS: return urlsplit(url)
    # Public app shells and static assets only; never fetch account/API requests.
    try:
        p = urlsplit(url)
        if p.scheme != 'https' or p.netloc != APP_HOST or p.fragment or len(url) > 4096:
            return None
        if url == APP_LAUNCHER_ROOT:
            return p
        if observed_ui_scope(p.path):
            return static_base(url)
        if p.path.startswith('/guest/'):
            return static_base(url)
        if url in PUBLIC_NAVIGATION_ALIASES:
            return p
        if timestamp_base(url):
            return p if app_url(timestamp_base(url)) else None
        if managed_manifest(url) or static_base(url) is not None:
            return p
        if p.path == APP_SIGNED_FLAGS_PATH:
            return p if not p.query else None
        if Path(p.path).suffix.lower() == '.jws':
            return None
        if p.path in APP_JSON_ROUTES:
            return p if not p.query else None
        if p.path in APP_PAGES:
            return p if not p.query or (p.path in {'/synapse/dashboard/', '/chroma-app/dashboard/'} and p.query == 'autoStart=1&forceHidden=1') else None
        if p.path not in APP_ROOT_FILES and not any(p.path.startswith(prefix) for prefix in APP_PAGES | APP_STATIC_ROOTS if prefix.endswith('/')):
            return None
        parts = p.path.split('/')[1:]
        if any(not re.fullmatch(r'[A-Za-z0-9_.-]+', x) or x in ('.', '..') for x in parts):
            return None
        if any(re.search(r'auth|token|session|account|login|logout|oauth|credential|password|secret|callback|sso|identity', x, re.I) for x in parts):
            return None
        if Path(p.path).suffix.lower() not in APP_STATIC:
            return None
        if p.query:
            return None
        return p
    except ValueError:
        return None


def public_json_query_details(query):
    # Diagnostic only: never authorize a route or record raw values. Unknown
    # names are redacted too, since a bare query token can itself be a secret.
    if not query:
        return 'fields=0; detail=none'
    allowed_names = {'d', 't', 'v', 'ts', '_', 'timestamp', 'time', 'version',
                     'rev', 'revision', '__WB_REVISION__', 'cache', 'cacheBust',
                     'cacheBuster', 'cachebust', 'cachebuster', 'nocache',
                     'attempt', 'lang', 'locale', 'l', 'build', 'date', 'rnd', 'r', 'filter'}
    def kind(value):
        if not value: return 'empty'
        if re.fullmatch(r'[0-9]+', value): return 'digits'
        if re.fullmatch(r'[0-9a-fA-F]+', value): return 'hex'
        if re.fullmatch(r'[0-9]+\.[0-9]+', value): return 'decimal'
        if value.lower() in ('true', 'false'): return 'boolean'
        return 'other'
    if len(query) > 4096:
        return 'oversize=true; detail=redacted'
    fields = query.split('&')
    details = []
    for field in fields[:12]:
        raw_name, sep, raw_value = field.partition('=')
        if not sep:
            decoded = unquote(raw_name)
            details.append('bare:%s:%d' % (kind(decoded), len(decoded)))
            continue
        name = unquote(raw_name)
        value = unquote(raw_value.replace('+', ' '))
        label = name if name in allowed_names else '<other-name:%d>' % len(name)
        detail='%s:%s:%d:encoded=%s' % (label, kind(value), len(value), '%' in raw_value or '+' in raw_value)
        if name=='filter':
            shape=('identifier' if re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]{0,127}',value) else
                   'path' if re.fullmatch(r'/?[A-Za-z0-9_./-]{1,256}',value) else
                   'pattern' if re.fullmatch(r'[A-Za-z0-9_./*?,-]{1,256}',value) else 'other')
            detail+=':selector='+shape
        details.append(detail)
    return 'fields=%d; detail=%s; truncated=%s' % (len(fields), ','.join(details), len(fields)>12)


def app_allowed_mime(p):
    if p.geturl() == APP_LAUNCHER_ROOT: return {'text/html'}
    if p._replace(query='').geturl() == ALISHA_MAP: return {'application/json','text/plain','application/octet-stream'}
    if p.geturl() in HAPTIC_HASHES: return {'application/zip','application/x-zip-compressed','application/octet-stream'}
    if p.path in APP_JSON_ROUTES:
        return {'application/json', 'application/manifest+json'}
    return {'text/html'} if p.path in APP_PAGES else APP_MIME.get(Path(p.path).suffix.lower(), set())


PACKAGE_SUFFIXES = {'.exe', '.msi', '.msix', '.msixbundle', '.cab', '.zip', '.7z', '.dll', '.msp', '.json', '.xml'}


AUX_MIME = {'.json': 'application/json', '.xml': 'application/xml'}


PACKAGE_LOCK = threading.RLock()


QUEUE = set()


INSTALL_QUEUE = set()


INSTALL_FLAGS = {}


INSTALL_VERSIONS = {}


INSTALL_DELIMITER = " ||\\ "


RECOVERY_QUEUE = set()


PACKAGES = {}


EXPECTED = {'https://manifest-assets.razersynapse.com/1767662505giWt125qSurroundSoundSetup-v1.0.1.21.exe': 106724520,
 'https://manifest-assets.razersynapse.com/1767668455TUKUrn1rVirtualRingLight-v2.0.0.28.exe': 87589208,
 'https://manifest-assets.razersynapse.com/1767852671ylY8NWN2THXSpatialAudioSetup-v2.0.1.21.exe': 130520168,
 'https://manifest-assets.razersynapse.com/1778658202qKgcx3XSRazerCentral_v7.23.0.1220.exe': 121821664,
 'https://manifest-assets.razersynapse.com/1785486685H9YLgvmuRazerGameManager_3.15.0.1200.exe': 62649280,
 'https://manifest-assets.razersynapse.com/1790653897NJTeVvQCRazerCortexSetup_11.12.0.14.exe': 262554168,
 'https://manifest-assets.razersynapse.com/1793153084EmDdSE8uRazerAxonSetup_2.12.1.0.exe': 64819688,
 'https://manifest-assets.razersynapse.com/179318447527ti9Sr3RazerChroma-Web-v4.0.896.exe': 3403848,
 'https://manifest-assets.razersynapse.com/1793184501MzUifyGfRazerAppEngineSetup-v4.0.896.exe': 227232264,
 'https://manifest-assets.razersynapse.com/17931846021RqzQhkfRazerSynapse4-Web-v4.0.896.exe': 3254824,
 'https://manifest-assets.razersynapse.com/1793844355LnMWjFPFStreamer_Companion_App_v2.0.1.31.exe': 108952680}


MODULES = {'https://app-assets.razer.com/files/ChromaApp/rz_chroma_ai_color_gen_v1.0.1.0.dll': (5638936,
                                                                                      '20604ff3a2193710a76147931da4528ae1092ad89149e517f7b95c8996d3e191'),
 'https://app-assets.razer.com/files/synapse/FirmwareUpdater/FirmwareUpdaterSDK_v1.0.1.031300.dll': (632056,
                                                                                                     'e204e2e1099d5948050c3aab23589b70bf8872928ba452bb2d9be36b00fdd572'),
 'https://app-assets.razer.com/files/synapse/FirmwareUpdater/Library/Razer_Upgrade_SDK_V25_v1.2.0.dll': (81096,
                                                                                                         '5899b2c58435460f98cba697e3600f00bef3f08cea12b436dd65d24a7ddc170e'),
 'https://app-assets.razer.com/files/synapse/FirmwareUpdater/Library/Ry_Online_Update_Dll_ouput_v1.0.1.dll': (2618056,
                                                                                                              'bc88e61f2809a217cab6a0d1566a64fbe456eddb5fccb22a61a592de80a577b2'),
 'https://app-assets.razer.com/files/synapse/FirmwareUpdater/Syn/RzFWSDKWrapper_v1.0.3.0.dll': (408264,
                                                                                                '0c6137afee7b08c1ebf18eaa37cd99db350a0765f3f5abc318aabb18c5ac6e76'),
 'https://app-assets.razer.com/files/synapse/LightingEngine/v4.0.55.0/RzLightingEngineApi_v4.0.55.0.dll': (2153672,
                                                                                                           'cd9fc2a61ff920b9b73e1f5e27632020e2f8586f443e426a875ad3b042b714fa'),
 'https://app-assets.razer.com/files/synapse/RzComDriver_v23.0.6.0.exe': (2789456,
                                                                          'd17bbc15e025bcee12948655ed5956bfe855019e626e497dd10ed40cb9a5e0dc'),
 'https://app-assets.razer.com/files/synapse/devices/common/AudioDLL/RzAudioCapture_v1.0.39.0.dll': (943816,
                                                                                                     '393a2018d8df829847d00ca4eb5551b56c594a740b363386f40b2d263bfd3b82'),
 'https://app-assets.razer.com/files/synapse/devices/common/AudioDLL/RzInterHaptics_V1.0.0.5.dll': (1324056,
                                                                                                    'cc2a78f8c9aeae01a5b2afb1ddac301b2fee11ca2be07824715060aadfe1f92e'),
 'https://app-assets.razer.com/files/synapse/devices/common/AudioDLL/RzInterhapticsHapticEncoder_v2.0.1.11.dll': (461992,
                                                                                                                  '433b2ee530babcb77d07e4efcc99320ba2509893a732d8b0046ab0c302e62801'),
 'https://app-assets.razer.com/files/synapse/devices/common/IoT/IoTNative_v1.0.20.0.dll': (617160,
                                                                                           'f2e86e50e994dc6f04385cdc60e79e38941199e81b0560f61b9039acd95dbeb8'),
 'https://app-assets.razer.com/files/synapse/devices/common/IoT/Razer_IoT_SDK_v2.0.10.071100.dll': (4786376,
                                                                                                    '6469bf29d42a7dae225bdb74797015d34120bda6116ed30f00f160069afd721b'),
 'https://app-assets.razer.com/files/synapse/devices/common/ProfileMigration/Sy3DataMigration_v1.0.13.0.dll': (672776,
                                                                                                               '79a960e86bde7ea3082ef66a26b0f88701dad3664e5e67e86c889b1fef6193a6'),
 'https://app-assets.razer.com/files/synapse/devices/common/RzDLLService/RazerAppEngine-cpuz-Setup-v1.0.0.8.exe': (999704,
                                                                                                                   'd2cea0664f76efebb61264de08fb35fbd90a2891f989283c087313d4d9ab42c9'),
 'https://app-assets.razer.com/files/synapse/devices/common/RzDLLService/RzDLLService_v1.0.30.0.exe': (695496,
                                                                                                       '11b9c35226089623ad774f9562cfc6f2f02d8d2dc1d5a50900e87c9bbcbd58a9'),
 'https://app-assets.razer.com/files/synapse/devices/common/RzDLLService/RzSystemCommon_v1.0.30.0.dll': (861384,
                                                                                                         'b3e20103e3dbd08bae40d5b4e347bf56a58110a93ee8457640806164a9b13088'),
 'https://app-assets.razer.com/files/synapse/devices/common/RzDLLService/RzSystemService_v1.0.30.0.dll': (491208,
                                                                                                          '645d8ffdcaefe57b06ab4dd9888a7ce028fe25052f87762c23c452d3936a3cf8'),
 'https://app-assets.razer.com/files/synapse/devices/common/RzDLLService/cpuidsdk64_v1.3.2.6.dll': (3303200,
                                                                                                    '8cb5704ffbf13be739f8a78c95b4769b0af807447100a4b51b2de6062e2712b4'),
 'https://app-assets.razer.com/files/synapse/devices/common/RzPowerTool/RzPowerTool_v1.0.18.0.exe': (1052296,
                                                                                                     'fc826508a70f990df16a1eb4f77aa2f63c35f7d380bca5b256a40609d61cf175'),
 'https://app-assets.razer.com/files/synapse/devices/common/WDL/1.0.46.0/razerwdl.msix': (10529,
                                                                                          'b2f2700c373e259bc10c81f7917f3853a71a28c38d2c9a9dad6d01673c78f050'),
 'https://app-assets.razer.com/files/synapse/devices/common/WDL/v1.0.46.0/razerwdl.exe': (4237512,
                                                                                          'ce2f7204d755e96e82887909288e0a6e3eb9566467c31994d3d393d946204700'),
 'https://app-assets.razer.com/files/synapse/devices/common/WDL/v1.0.46.0/rz_lamp_array_v1.0.46.0.dll': (1853640,
                                                                                                         '9d7a188c3f836c6cf20d35ac8df7e988ba418ef47608c2a297e00fd21c333692'),
 'https://app-assets.razer.com/files/synapse/gms3/RazerGameManager_3.15.0.1200.exe': (62649280,
                                                                                      '352655029a1f3d9ba2425a2818475d2b82e29d16f874a852b426ac49edff3171'),
 'https://app-assets.razer.com/files/synapse/lighting_driver_v1.9.14.0.dll': (968392,
                                                                              '9b701a56c5ed0c1c30d26452fb5752ee328304a197f9a36cd3c51e0cd6a4de6b'),
 'https://app-assets.razer.com/files/synapse/wLauncher_v1.0.5.0.exe': (240904,
                                                                       '695340d1969189721772c5ceabd1921bf5a27f5bd916026d2c618da5011671a5')}


UPDATE_ENGINE_URL = 'https://cdn.razersynapse.com/1763707613wAQiFYoPRzUpdateEngineServiceInstaller_v1.10.21.0.exe'


OBSERVED_MODULE_URLS = {
    HUE_DLL,  # Original CDN OPTIONS 200 and ranged GET 206 verified.
    'https://app-assets.razer.com/files/synapse/chroma_native_sdk_v1.6.0.0.dll',
    'https://app-assets.razer.com/files/synapse/chromaStudioNative_v1.0.13.1.dll',
    'https://app-assets.razer.com/files/synapse/Razer_Chroma_SDK_Core_v4.1.0.10151444.exe',
    'https://app-assets.razer.com/files/synapse/audvisNative_v1.0.23.0.dll',
    'https://app-assets.razer.com/files/synapse/Razer_Chroma_SDK_Devices_v4.1.0.10151513.exe',
    'https://app-assets.razer.com/files/synapse/Razer_Chroma_Connect_SDK_Core_v4.0.1.exe',
    'https://app-assets.razer.com/files/synapse/RzChromaSDKProxy_v1.2.4.10151518.dll',
    'https://app-assets.razer.com/files/synapse/Razer_Chroma_Stream_v1.3.3.exe',
    'https://app-assets.razer.com/files/synapse/devices/common/Sensa/RzSensaBridge_v1.0.10.0.dll',
    'https://app-assets.razer.com/files/synapse/devices/common/Sensa/SensaBridgeLibrary_v1.0.2.0.dll',
    'https://app-assets.razer.com/files/ChromaApp/RazerExperienceService-Setup-v1.0.8.09180913.exe',
    'https://app-assets.razer.com/files/synapse/RGSUpdaterInstaller-1.2.0.9290716-win64.exe',
    'https://app-assets.razer.com/files/synapse/devices/common/AudioDLL/RazerAppEngine-InterHaptics-Setup-v1.2.2.0.exe',
}


MODULES.update({'https://app-assets.razer.com/files/synapse/devices/common/RzDLLService/cpuidsdk64_v1.3.2.6.dll': (3303200, '8cb5704ffbf13be739f8a78c95b4769b0af807447100a4b51b2de6062e2712b4'), 'https://app-assets.razer.com/files/synapse/gms3/RazerGameManager_3.15.0.1200.exe': (62649280, '352655029a1f3d9ba2425a2818475d2b82e29d16f874a852b426ac49edff3171'), 'https://app-assets.razer.com/files/synapse/FirmwareUpdater/FirmwareUpdaterSDK_v1.0.1.031300.dll': (632056, 'e204e2e1099d5948050c3aab23589b70bf8872928ba452bb2d9be36b00fdd572'), 'https://app-assets.razer.com/files/synapse/devices/common/IoT/IoTNative_v1.0.20.0.dll': (617160, 'f2e86e50e994dc6f04385cdc60e79e38941199e81b0560f61b9039acd95dbeb8'), 'https://app-assets.razer.com/files/synapse/lighting_driver_v1.9.14.0.dll': (968392, '9b701a56c5ed0c1c30d26452fb5752ee328304a197f9a36cd3c51e0cd6a4de6b'), 'https://app-assets.razer.com/files/synapse/LightingEngine/v4.0.55.0/RzLightingEngineApi_v4.0.55.0.dll': (2153672, 'cd9fc2a61ff920b9b73e1f5e27632020e2f8586f443e426a875ad3b042b714fa'), 'https://app-assets.razer.com/files/synapse/RzComDriver_v23.0.6.0.exe': (2789456, 'd17bbc15e025bcee12948655ed5956bfe855019e626e497dd10ed40cb9a5e0dc'), 'https://app-assets.razer.com/files/synapse/devices/common/IoT/Razer_IoT_SDK_v2.0.10.071100.dll': (4786376, '6469bf29d42a7dae225bdb74797015d34120bda6116ed30f00f160069afd721b'), 'https://app-assets.razer.com/files/synapse/FirmwareUpdater/Library/Razer_Upgrade_SDK_V25_v1.2.0.dll': (81096, '5899b2c58435460f98cba697e3600f00bef3f08cea12b436dd65d24a7ddc170e'), 'https://app-assets.razer.com/files/synapse/devices/common/WDL/v1.0.46.0/razerwdl.exe': (4237512, 'ce2f7204d755e96e82887909288e0a6e3eb9566467c31994d3d393d946204700'), 'https://app-assets.razer.com/files/synapse/devices/common/WDL/1.0.46.0/razerwdl.msix': (10529, 'b2f2700c373e259bc10c81f7917f3853a71a28c38d2c9a9dad6d01673c78f050'), 'https://app-assets.razer.com/files/synapse/FirmwareUpdater/Library/Ry_Online_Update_Dll_ouput_v1.0.1.dll': (2618056, 'bc88e61f2809a217cab6a0d1566a64fbe456eddb5fccb22a61a592de80a577b2'), 'https://app-assets.razer.com/files/synapse/devices/common/AudioDLL/RzAudioCapture_v1.0.39.0.dll': (943816, '393a2018d8df829847d00ca4eb5551b56c594a740b363386f40b2d263bfd3b82'), 'https://app-assets.razer.com/files/ChromaApp/rz_chroma_ai_color_gen_v1.0.1.0.dll': (5638936, '20604ff3a2193710a76147931da4528ae1092ad89149e517f7b95c8996d3e191'), 'https://app-assets.razer.com/files/synapse/devices/common/RzDLLService/RzDLLService_v1.0.30.0.exe': (695496, '11b9c35226089623ad774f9562cfc6f2f02d8d2dc1d5a50900e87c9bbcbd58a9'), 'https://app-assets.razer.com/files/synapse/FirmwareUpdater/Syn/RzFWSDKWrapper_v1.0.3.0.dll': (408264, '0c6137afee7b08c1ebf18eaa37cd99db350a0765f3f5abc318aabb18c5ac6e76'), 'https://app-assets.razer.com/files/synapse/devices/common/AudioDLL/RzInterHaptics_V1.0.0.5.dll': (1324056, 'cc2a78f8c9aeae01a5b2afb1ddac301b2fee11ca2be07824715060aadfe1f92e'), 'https://app-assets.razer.com/files/synapse/devices/common/AudioDLL/RzInterhapticsHapticEncoder_v2.0.1.11.dll': (461992, '433b2ee530babcb77d07e4efcc99320ba2509893a732d8b0046ab0c302e62801'), 'https://app-assets.razer.com/files/synapse/devices/common/WDL/v1.0.46.0/rz_lamp_array_v1.0.46.0.dll': (1853640, '9d7a188c3f836c6cf20d35ac8df7e988ba418ef47608c2a297e00fd21c333692'), 'https://app-assets.razer.com/files/synapse/devices/common/RzPowerTool/RzPowerTool_v1.0.18.0.exe': (1052296, 'fc826508a70f990df16a1eb4f77aa2f63c35f7d380bca5b256a40609d61cf175'), 'https://app-assets.razer.com/files/synapse/devices/common/RzDLLService/RzSystemCommon_v1.0.30.0.dll': (861384, 'b3e20103e3dbd08bae40d5b4e347bf56a58110a93ee8457640806164a9b13088'), 'https://app-assets.razer.com/files/synapse/devices/common/RzDLLService/RzSystemService_v1.0.30.0.dll': (491208, '645d8ffdcaefe57b06ab4dd9888a7ce028fe25052f87762c23c452d3936a3cf8'), 'https://app-assets.razer.com/files/synapse/devices/common/RzDLLService/RazerAppEngine-cpuz-Setup-v1.0.0.8.exe': (999704, 'd2cea0664f76efebb61264de08fb35fbd90a2891f989283c087313d4d9ab42c9'), 'https://app-assets.razer.com/files/synapse/devices/common/ProfileMigration/Sy3DataMigration_v1.0.13.0.dll': (672776, '79a960e86bde7ea3082ef66a26b0f88701dad3664e5e67e86c889b1fef6193a6'), 'https://app-assets.razer.com/files/synapse/audvisNative_v1.0.23.0.dll': (511752, 'b1df319d51ba69a89e7ccff9f74834238b9c3514ca858c849cdcee84696d8ba6'), 'https://app-assets.razer.com/files/synapse/chroma_native_sdk_v1.6.0.0.dll': (917128, '925f71bdf212aea61b6ba745384a0803510aeeff3f31c136cbbb5892821b2c6f'), 'https://app-assets.razer.com/files/synapse/chromaStudioNative_v1.0.13.1.dll': (1036424, 'c9a61daec651215975dc9cd4c7f6a8037b6855981b403e6a9449b2e9bd102778'), 'https://app-assets.razer.com/files/synapse/Razer_Chroma_Connect_SDK_Core_v4.0.1.exe': (1080368, 'd884ffbdf2dd0fdab2a7dd6b09a6c68b425996c0ded3d67e504e52871ef6d100'), 'https://app-assets.razer.com/files/synapse/Razer_Chroma_SDK_Core_v4.0.2.08241000.exe': (4766288, 'eed8c757c319c7749f6f8c821727a0e97bff8d9a1f48d33f0542de99c60ae32c'), 'https://app-assets.razer.com/files/synapse/Razer_Chroma_SDK_Devices_v4.0.3.09211418.exe': (3090360, 'ec6976f2cde35363d9bdd44e802e5b59b3e11cee628119a14402f3637cd6af9c'), 'https://app-assets.razer.com/files/synapse/Razer_Chroma_Stream_v1.3.3.exe': (948344, '6f3dcec0d2a102461f5c4442273a62ec3bf10b40e20b156c3151fcc76405c1fa'), 'https://app-assets.razer.com/files/synapse/RzChromaSDKProxy_v1.2.3.2.dll': (359112, 'e268ea62bdfc0a65194f580b66f6d907b1e2bdcf9cb474d737364adcdcabe88e'), 'https://app-assets.razer.com/files/synapse/devices/common/Sensa/RzSensaBridge_v1.0.10.0.dll': (552136, '57810c6464677dfca4cd3ce0ff165b2e7cc27ad7e68422fa3235d9e0ba13053a'), 'https://app-assets.razer.com/files/synapse/devices/common/Sensa/SensaBridgeLibrary_v1.0.2.0.dll': (214728, '934ce2ca228f98f380fe65afd6bc37d6d5177d5b91a7f95ac2e24f0a7ac9b7a8'), 'https://app-assets.razer.com/files/ChromaApp/RazerExperienceService-Setup-v1.0.8.09180913.exe': (35563272, '5cd479b35faa32514dd64a6e6249f7330160acdc04e0bb8dc2d2b2fee70683e4'), 'https://app-assets.razer.com/files/synapse/RGSUpdaterInstaller-1.2.0.9290716-win64.exe': (13688088, 'b6fc8e68c990a84149344e497342f9728d97bfc923bc51bc11006c0bbab9f4fd'), 'https://app-assets.razer.com/files/synapse/devices/common/AudioDLL/RazerAppEngine-InterHaptics-Setup-v1.2.2.0.exe': (2152432, '20347405a0ec7150f9dc9a07603f333c4d1cbee769adb7e6949ffece2206c9f2'), 'https://app-assets.razer.com/files/synapse/Razer_Chroma_SDK_Core_v4.1.0.10151444.exe': (4772592, '1ec04e88d90086973cb70050603dc716c1255df42814459ea554671173959689'), 'https://app-assets.razer.com/files/synapse/Razer_Chroma_SDK_Devices_v4.1.0.10151513.exe': (3302360, 'ba4f8399d211f87652ee5a9e451ff4601121110bd95e1584145ca3012aaec1ce'), 'https://app-assets.razer.com/files/synapse/RzChromaSDKProxy_v1.2.4.10151518.dll': (364232, '60aaacba2b0683eff9bc9cca6b1d68a0fcae926d25dba0b9cf87d5970d434195')})


OBSERVED_MODULE_URLS.update({'https://app-assets.razer.com/files/synapse/lighting_driver_v1.9.14.0.dll', 'https://app-assets.razer.com/files/synapse/audvisNative_v1.0.23.0.dll', 'https://app-assets.razer.com/files/synapse/devices/common/Sensa/RzSensaBridge_v1.0.10.0.dll', 'https://app-assets.razer.com/files/ChromaApp/rz_chroma_ai_color_gen_v1.0.1.0.dll', 'https://app-assets.razer.com/files/synapse/devices/common/RzDLLService/RzDLLService_v1.0.30.0.exe', 'https://app-assets.razer.com/files/synapse/devices/common/WDL/v1.0.46.0/rz_lamp_array_v1.0.46.0.dll', 'https://app-assets.razer.com/files/synapse/RzChromaSDKProxy_v1.2.3.2.dll', 'https://app-assets.razer.com/files/synapse/devices/common/AudioDLL/RzAudioCapture_v1.0.39.0.dll', 'https://app-assets.razer.com/files/synapse/RzComDriver_v23.0.6.0.exe', 'https://app-assets.razer.com/files/synapse/FirmwareUpdater/Syn/RzFWSDKWrapper_v1.0.3.0.dll', 'https://app-assets.razer.com/files/synapse/devices/common/RzPowerTool/RzPowerTool_v1.0.18.0.exe', 'https://app-assets.razer.com/files/synapse/Razer_Chroma_Connect_SDK_Core_v4.0.1.exe', 'https://app-assets.razer.com/files/synapse/devices/common/Sensa/SensaBridgeLibrary_v1.0.2.0.dll', 'https://app-assets.razer.com/files/ChromaApp/RazerExperienceService-Setup-v1.0.8.09180913.exe', 'https://app-assets.razer.com/files/synapse/devices/common/AudioDLL/RazerAppEngine-InterHaptics-Setup-v1.2.2.0.exe', 'https://app-assets.razer.com/files/synapse/devices/common/WDL/v1.0.46.0/razerwdl.exe', 'https://app-assets.razer.com/files/synapse/devices/common/AudioDLL/RzInterHaptics_V1.0.0.5.dll', 'https://app-assets.razer.com/files/synapse/devices/common/RzDLLService/cpuidsdk64_v1.3.2.6.dll', 'https://app-assets.razer.com/files/synapse/devices/common/RzDLLService/RzSystemService_v1.0.30.0.dll', 'https://app-assets.razer.com/files/synapse/chromaStudioNative_v1.0.13.1.dll', 'https://app-assets.razer.com/files/synapse/Razer_Chroma_SDK_Core_v4.0.2.08241000.exe', 'https://app-assets.razer.com/files/synapse/FirmwareUpdater/Library/Razer_Upgrade_SDK_V25_v1.2.0.dll', 'https://app-assets.razer.com/files/synapse/gms3/RazerGameManager_3.15.0.1200.exe', 'https://app-assets.razer.com/files/synapse/devices/common/AudioDLL/RzInterhapticsHapticEncoder_v2.0.1.11.dll', 'https://app-assets.razer.com/files/synapse/chroma_native_sdk_v1.6.0.0.dll', 'https://app-assets.razer.com/files/synapse/LightingEngine/v4.0.55.0/RzLightingEngineApi_v4.0.55.0.dll', 'https://app-assets.razer.com/files/synapse/devices/common/IoT/Razer_IoT_SDK_v2.0.10.071100.dll', 'https://app-assets.razer.com/files/synapse/Razer_Chroma_Stream_v1.3.3.exe', 'https://app-assets.razer.com/files/synapse/devices/common/WDL/1.0.46.0/razerwdl.msix', 'https://app-assets.razer.com/files/synapse/devices/common/ProfileMigration/Sy3DataMigration_v1.0.13.0.dll', 'https://app-assets.razer.com/files/synapse/Razer_Chroma_SDK_Devices_v4.1.0.10151513.exe', 'https://app-assets.razer.com/files/synapse/devices/common/RzDLLService/RzSystemCommon_v1.0.30.0.dll', 'https://app-assets.razer.com/files/synapse/devices/common/IoT/IoTNative_v1.0.20.0.dll', 'https://app-assets.razer.com/files/synapse/FirmwareUpdater/Library/Ry_Online_Update_Dll_ouput_v1.0.1.dll', 'https://app-assets.razer.com/files/synapse/RzChromaSDKProxy_v1.2.4.10151518.dll', 'https://app-assets.razer.com/files/synapse/Razer_Chroma_SDK_Core_v4.1.0.10151444.exe', 'https://app-assets.razer.com/files/synapse/devices/common/RzDLLService/RazerAppEngine-cpuz-Setup-v1.0.0.8.exe', 'https://app-assets.razer.com/files/synapse/RGSUpdaterInstaller-1.2.0.9290716-win64.exe', 'https://app-assets.razer.com/files/synapse/FirmwareUpdater/FirmwareUpdaterSDK_v1.0.1.031300.dll', 'https://app-assets.razer.com/files/synapse/Razer_Chroma_SDK_Devices_v4.0.3.09211418.exe'})


ADDITIONAL_INSTALLERS = {'https://manifest-assets.razersynapse.com/1767662505giWt125qSurroundSoundSetup-v1.0.1.21.exe',
 'https://manifest-assets.razersynapse.com/1767668455TUKUrn1rVirtualRingLight-v2.0.0.28.exe',
 'https://manifest-assets.razersynapse.com/1767852671ylY8NWN2THXSpatialAudioSetup-v2.0.1.21.exe',
 'https://manifest-assets.razersynapse.com/1793844355LnMWjFPFStreamer_Companion_App_v2.0.1.31.exe'}


MODULES[HUE_DLL] = (3448520, '1544d6cba1844f35c863d4b540fb68cb037b5f3cb86fad08705f9b000c94b83f')


KNOWN_ADDITIONAL = set(MODULES) | OBSERVED_MODULE_URLS | {UPDATE_ENGINE_URL, APP_LAUNCHER_ROOT} | APP_KNOWN_URLS | MANIFEST_URLS | ADDITIONAL_INSTALLERS


OBSERVED_STATIC_HASHES[APP_LAUNCHER_ROOT] = APP_LAUNCHER_SHA256


EXPECTED.update({APP_LAUNCHER_ROOT: 2957, APP_LAUNCHER_REDIRECT: 169})


EXPECTED.update({url: entry[0] for url, entry in MODULES.items()})


def initialize_project():
    # Initialize the resource root without importing external state.
    ROOT.mkdir(parents=True, exist_ok=True)


def package_url(url):
    if private_device_url(url): return None
    # No arbitrary destinations, credentials, query tokens, or unsafe Windows paths.
    try:
        p = urlsplit(url)
        if p.netloc == APP_HOST:
            if p.path.startswith('/hapticfolders/') and p.path.lower().endswith('.zip'):
                return p if url in HAPTIC_HASHES and p.scheme=='https' and not p.query and not p.fragment else None
            if url in HAPTIC_HASHES and p.scheme=='https': return p
            return None if timestamp_base(url) or url in PUBLIC_NAVIGATION_ALIASES else app_url(url)
        if p.scheme != 'https' or p.netloc not in PACKAGE_HOSTS or p.query or p.fragment:
            return None
        if url == THX_VIDEO: return p
        if p.netloc == 'app-assets.razer.com' and not (p.path.startswith('/files/') or optional_metadata(url) or url in RELEASE_NOTE_HASHES):
            return None
        parts = p.path.split('/')[1:]
        if not parts or any(not re.fullmatch(r'[A-Za-z0-9_.-]+', x) or x in ('.','..') or x.endswith('.') or x.split('.')[0].upper() in {'CON','PRN','AUX','NUL',*[f'COM{i}' for i in range(1,10)],*[f'LPT{i}' for i in range(1,10)]} for x in parts):
            return None
        if Path(p.path).suffix.lower() not in PACKAGE_SUFFIXES:
            return None
        return p
    except ValueError:
        return None


def package_path(url):
    p = package_url(url)
    if p is None:
        raise ValueError('Unsupported package URL')
    if p.netloc == APP_HOST:
        root = RESOURCE_ROOT.resolve() / APP_HOST
        path = (root / (hashlib.sha256(url.encode('utf-8')).hexdigest() + '.resource')).resolve()
        if not path.is_relative_to(root) or not path.is_relative_to(RESOURCE_ROOT.resolve()):
            raise OSError('Unsafe app resource path')
        return path
    # HTTP and HTTPS use separate storage to avoid silently conflating content.
    root = RESOURCE_ROOT.resolve() / (p.netloc if p.scheme == 'https' else Path('http') / p.netloc)
    path = (root / p.path.lstrip('/')).resolve()
    if not path.is_relative_to(root) or not path.is_relative_to(RESOURCE_ROOT.resolve()):
        raise OSError('Unsafe package path')
    return path


def lighting_manifest_ids(url):
    """Recognize public model and edition selectors, not physical device identifiers."""
    p = package_url(url)
    if not p or p.scheme != 'https' or p.netloc != APP_HOST or p.query or p.fragment:
        return None
    m = re.fullmatch(r'/synapse/products/([0-9]{1,8})/mw/lighting-manifests/DeviceManifest_([0-9]{1,8})_([0-9]{1,8})\.json', p.path)
    if m:
        return (m[2], m[3], 'Product middleware') if m[1] == m[2] else None
    m = re.fullmatch(r'/synapse/lighting-engine/manifest/DeviceManifest_([0-9]{1,8})_([0-9]{1,8})\.json', p.path)
    return (m[1], m[2], 'Lighting engine') if m else None


def installation_url(url):
    # Preserve the public CDN/path policy, with an explicit exception for device lighting manifests.
    p = package_url(url)
    return bool(p and (lighting_manifest_ids(url) or (p.netloc != APP_HOST and
                Path(p.path).suffix.lower() in PACKAGE_SUFFIXES - {'.json', '.xml'})))


def recovery_url(url):
    return bool(not installation_url(url) and
                (package_url(url) or api_url(url) or user_discovery_url(url)))


def installation_label(url):
    """Derive a public description without using machine identifiers."""
    p = urlsplit(url)
    filename = p.path.rsplit('/', 1)[-1]
    suffix = Path(filename).suffix.lower()
    lighting = lighting_manifest_ids(url)
    if lighting:
        product, edition, location = lighting
        name = {'170':'Razer Basilisk V3 Pro', '678':'Razer Huntsman V3 Pro', '769':'Philips Hue'}.get(product, 'Razer product ' + product)
        return f'{name} - Lighting manifest - {location} - Product {product} - Edition {edition} - {filename}'
    device = re.search(r'/devices/([0-9]{1,8})/', p.path)
    name = {'170':'Razer Basilisk V3 Pro', '678':'Razer Huntsman V3 Pro', '769':'Philips Hue'}.get(device.group(1), '') if device else ''
    if not name:
        for pattern, title in ((r'^PID00(?:aa|ac)Drv', 'Razer Basilisk V3 Pro'), (r'^PID02a6Drv', 'Razer Huntsman V3 Pro'), (r'^philipshue', 'Philips Hue'), (r'^RazerSynapse4', 'Razer Synapse 4'), (r'^RazerChroma-Web', 'Razer Chroma'), (r'^RazerAppEngine', 'Razer AppEngine')):
            if re.match(pattern, filename, re.I):
                name = title; break
    if not name and device: name = 'Razer product ' + device.group(1)
    kind = 'Device driver' if re.match(r'^PID[0-9a-f]+Drv', filename, re.I) else 'Native DLL' if suffix == '.dll' else 'Installer package' if suffix in {'.exe','.msi','.msp','.msix','.msixbundle'} else 'Installation archive'
    return ' - '.join(filter(None, (name, kind, filename)))


PRIMARY_INSTALLERS = (
    ('THXSpatialAudioSetup', 'THX SPATIAL AUDIO'),
    ('Streamer_Companion_App', 'STREAMER COMPANION APP'),
    ('VirtualRingLight', 'RAZER VIRTUAL RING LIGHT'),
    ('SurroundSoundSetup', '7.1 SURROUND SOUND'),
    ('RazerSynapse4-Web', 'RAZER SYNAPSE 4'),
    ('RazerChroma-Web', 'RAZER CHROMA APP'),
    ('RazerAxonSetup', 'RAZER AXON'),
    ('RazerCortexSetup', 'RAZER CORTEX'),
)


def primary_application(url):
    if not installation_url(url): return None
    p = urlsplit(url)
    if p.netloc not in {CDN, 'cdn.razersynapse.com'}: return None
    filename = p.path.rsplit('/', 1)[-1]
    for family, name in PRIMARY_INSTALLERS:
        if re.fullmatch(r'(?:[0-9]{10}[A-Za-z0-9]*)?' + re.escape(family) +
                        r'[-_]v?[0-9]+(?:\.[0-9]+)*\.exe', filename, re.I):
            return name
    return None


def report_label(url):
    name = primary_application(url)
    return name + ' - Primary Application Installer' if name else installation_label(url)


def installation_report(entries):
    return ''.join(u + INSTALL_DELIMITER + report_label(u) +
                   ''.join(' - Manifest resource version ' + v for v in sorted(INSTALL_VERSIONS.get(u,set()))) +
                   ''.join(' - ' + flag for flag in ('Requested','Manifest declared','Archived version') if flag in INSTALL_FLAGS.get(u, set())) + '\n'
                   for u in sorted(entries)).encode('utf-8')


def load_resource_queues():
    """Migrate URL-only and annotated entries without losing recovery URLs."""
    with PACKAGE_LOCK:
        install, recovery = set(), set()
        ignored = 0
        for path in (FILES, COMPONENT_FILES, RECOVERY_FILES):
            if not path.is_file(): continue
            for line in path.read_text(encoding='utf-8-sig').splitlines():
                raw, _, description = line.partition('||\\')
                url = raw.strip()
                if not url: continue
                if installation_url(url):
                    install.add(url)
                    # Accept only generated public labels and fixed provenance flags.
                    # Never carry arbitrary pasted identifiers or notes into the report.
                    rest = description.strip()
                    label = next((x for x in (report_label(url), installation_label(url)) if rest.startswith(x)), report_label(url))
                    if rest.startswith(label):
                        tail = rest[len(label):]
                        versions = set(re.findall(r' - Manifest resource version ([0-9]{1,6}(?:\.[0-9]{1,6}){1,5})', tail))
                        version_prefix = ''.join(' - Manifest resource version '+v for v in sorted(versions))
                        flags = {f for f in ('Requested','Manifest declared','Archived version') if ' - '+f in tail}
                        if tail == version_prefix + ''.join(' - '+f for f in ('Requested','Manifest declared','Archived version') if f in flags):
                            INSTALL_FLAGS.setdefault(url,set()).update(flags)
                            INSTALL_VERSIONS.setdefault(url,set()).update(versions)
                elif recovery_url(url): recovery.add(url)
                else: ignored += 1
        primary = {u for u in install if primary_application(u)}
        components = install - primary
        # Publish separated inventories before updating the primary list.
        for path, body in ((RECOVERY_FILES, ''.join(u+'\n' for u in sorted(recovery)).encode('utf-8')), (COMPONENT_FILES, installation_report(components)), (FILES, installation_report(primary))):
            if not path.is_file() or path.read_bytes() != body: atomic_write(path, body)
        INSTALL_QUEUE.update(install)
        RECOVERY_QUEUE.update(recovery)
        QUEUE.update(install | recovery)
        logger.info('RESOURCE QUEUES | installation=%d | recovery=%d | unsupported_discarded=%d | primary=%d | components=%d', len(install), len(recovery), ignored, len(primary), len(components))


class ConsoleResourceFormatter(logging.Formatter):
    def format(self, record):
        # Copy the record so the persistent handler can never see console text.
        if hasattr(record, 'console_resource_message'):
            record = logging.makeLogRecord(record.__dict__.copy())
            record.msg, record.args = record.console_resource_message, ()
        return super().format(record)


def capture_package(url, provenance=None, version=None):
    if package_url(url) is not None:
        capture_url(url, 'PACKAGE', provenance, version)


def capture_url(url, kind, provenance=None, version=None):
    if private_device_url(url): return
    if installation_url(url):
        path, entries, label = (FILES if primary_application(url) else COMPONENT_FILES), INSTALL_QUEUE, 'INSTALLATION'
    elif recovery_url(url):
        path, entries, label = RECOVERY_FILES, RECOVERY_QUEUE, kind
    else: return
    with PACKAGE_LOCK:
        old = INSTALL_FLAGS.get(url,set()).copy()
        old_versions = INSTALL_VERSIONS.get(url,set()).copy()
        if path in (FILES, COMPONENT_FILES) and isinstance(version,str) and re.fullmatch(r'[0-9]{1,6}(?:\.[0-9]{1,6}){1,5}',version):
            INSTALL_VERSIONS.setdefault(url,set()).add(version)
        if path in (FILES, COMPONENT_FILES) and provenance in {'Requested','Manifest declared','Archived version'}:
            INSTALL_FLAGS.setdefault(url,set()).add(provenance)
        if url not in entries or (path in (FILES, COMPONENT_FILES) and (old != INSTALL_FLAGS.get(url,set()) or old_versions != INSTALL_VERSIONS.get(url,set()))):
            try:
                body = installation_report({u for u in entries | {url} if bool(primary_application(u)) == (path == FILES)}) if path in (FILES, COMPONENT_FILES) else ''.join(u+'\n' for u in sorted(entries | {url})).encode('utf-8')
                atomic_write(path, body)
            except OSError as exc:
                if path in (FILES, COMPONENT_FILES):
                    INSTALL_FLAGS[url] = old
                    INSTALL_VERSIONS[url] = old_versions
                logger.warning('%s | capture write failed | %s', label, type(exc).__name__)
                return
            entries.add(url); QUEUE.add(url)
            logger.info('%s | CAPTURED | %s', label, url)


def file_digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for chunk in iter(lambda: f.read(1024*1024), b''):
            h.update(chunk)
    return h.hexdigest()


RESOURCE_HEADERS = ('Content-Type', 'ETag', 'Last-Modified', 'Accept-Ranges',
                    'Cache-Control', 'Expires', 'Pragma', 'Surrogate-Control', 'Vary', 'x-amz-meta-sha256',
                    'x-amz-meta-s3b-last-modified', 'Access-Control-Allow-Origin',
                    'Access-Control-Allow-Methods', 'Access-Control-Allow-Credentials',
                    'Access-Control-Expose-Headers', 'Access-Control-Allow-Headers',
                    'Access-Control-Max-Age')


METADATA_ORIGIN = 'https://apps.razer.com'


def original_headers(response):
    result = {}
    for name in RESOURCE_HEADERS:
        value = response.getheader(name)
        if value and len(value) <= 4096 and re.fullmatch(r'[\x20-\x7e]+', value):
            result[name] = value
    digest = result.get('x-amz-meta-sha256')
    if digest is not None and not re.fullmatch(r'[a-fA-F0-9]{64}', digest):
        raise ValueError('Invalid original SHA-256 metadata')
    return result


def validate_vendor_digest(url, digest, headers):
    vendor = headers.get('x-amz-meta-sha256')
    if vendor and vendor.lower() != digest.lower():
        raise ValueError('Vendor SHA-256 mismatch')
    if url in HAPTIC_HASHES and digest.lower()!=HAPTIC_HASHES[url]: raise ValueError('Haptic manifest SHA-256 mismatch')
    if url in MODULES and digest.lower() != MODULES[url][1]:
        raise ValueError('Manifest SHA-256 mismatch')


def metadata_record(url, record, headers):
    validate_vendor_digest(url, record['sha256'], headers)
    updated = dict(record, original_headers=headers, metadata_origin=METADATA_ORIGIN,
                   metadata_version=1)
    if 'Content-Type' in headers:
        updated['content_type'] = headers['Content-Type']
    if 'ETag' in headers:
        updated['etag'] = headers['ETag']
    if 'x-amz-meta-sha256' in headers:
        updated['vendor_sha256'] = headers['x-amz-meta-sha256'].lower()
    return updated


def refresh_package_metadata(url):
    # Only retrieve metadata from the authenticated public origin, never localhost.
    p = package_url(url)
    if p is None or not public_cdn(p.netloc):
        raise OSError('CDN redirected or unavailable')
    conn = http.client.HTTPSConnection(p.netloc, timeout=15, context=ssl.create_default_context())
    resolvers.pin(conn)
    try:
        conn.connect()
        if not ipaddress.ip_address(conn.sock.getpeername()[0]).is_global:
            raise OSError('Nonpublic peer')
        conn.request('HEAD', p.path + ('?' + p.query if p.query else ''), headers={
            'Accept-Encoding': 'identity', 'Origin': METADATA_ORIGIN,
            'User-Agent': USER_AGENT})
        r = farm_maintenance.upstream_response(conn)
        if r.status != 200 or r.getheader('Content-Encoding', 'identity').lower() != 'identity':
            raise OSError(f'Original metadata HTTP {r.status}')
        if r.getheader('Set-Cookie') and p.netloc == APP_HOST:
            raise OSError('Nonpublic application response')
        headers = original_headers(r)
        old = PACKAGES[url]
        length = r.getheader('Content-Length')
        # A changed object must be fetched and validated before replacing local metadata.
        if length is not None and int(length) != old['bytes']:
            return False
        if headers.get('x-amz-meta-sha256') and headers['x-amz-meta-sha256'].lower() != old['sha256']:
            return False
        if not headers.get('x-amz-meta-sha256') and (not old.get('etag') or old['etag'].startswith('W/') or headers.get('ETag') != old['etag']):
            raise OSError('Cannot confirm original object identity from HEAD')
        if p.netloc == APP_HOST and headers.get('Content-Type', '').split(';',1)[0].strip().lower() not in app_allowed_mime(p):
            raise OSError('Unexpected application content type')
        PACKAGES[url] = metadata_record(url, old, headers)
        atomic_write(PACKAGE_INDEX, json.dumps(PACKAGES, indent=2, sort_keys=True).encode())
        logger.info('METADATA | RECOVERED | %s | vendor_sha256=%s', url, PACKAGES[url].get('vendor_sha256','unavailable'))
        return True
    finally:
        conn.close()


def package_valid(url):
    if package_url(url) is None: return False
    record = PACKAGES.get(url)
    path = package_path(url)
    return (isinstance(record, dict) and path.is_file() and
            path.stat().st_size == record.get('bytes') and
            (url not in EXPECTED or path.stat().st_size == EXPECTED[url]) and
            file_digest(path) == record.get('sha256') and
            (url not in MODULES or record.get('sha256') == MODULES[url][1]) and
            (url not in HAPTIC_HASHES or record.get('sha256') == HAPTIC_HASHES[url]) and
            (url not in EMPTY_RESOURCE_MANIFESTS or record.get('sha256') == EMPTY_RESOURCE_SHA256) and
            (url not in ORIGIN_REVISION_ALIASES or record.get('sha256') == ORIGIN_REVISION_ALIASES[url]) and
            (url not in OBSERVED_STATIC_HASHES or record.get('sha256') == OBSERVED_STATIC_HASHES[url]) and
            (not record.get('vendor_sha256') or record.get('sha256') == record.get('vendor_sha256')) and
            (url != APP_LAUNCHER_REDIRECT or (record.get('status') == 301 and record.get('location') == APP_LAUNCHER_LOCATION)) and
            (urlsplit(url).netloc != APP_HOST or record.get('content_type', '').split(';', 1)[0].lower() in app_allowed_mime(urlsplit(url))))


def validate_signed_flags(body):
    # Structural check only; the original application retains signature verification.
    # Never rewrite or sign the configuration; fallback uses exact archived bytes.
    if len(body) > 1024 * 1024:
        raise ValueError('Excessive signed configuration size')
    parts = body.strip().split(b'.')
    if len(parts) != 3 or any(not re.fullmatch(rb'[A-Za-z0-9_-]+', part) for part in parts):
        raise ValueError('Invalid compact JWS structure')
    decoded = [_decode_urlsafe(part + b'=' * (-len(part) % 4)) for part in parts]
    header = json.loads(decoded[0])
    payload = json.loads(decoded[1])
    if not isinstance(header, dict) or not isinstance(header.get('alg'), str) or header['alg'].lower() == 'none' or not isinstance(payload, dict) or not decoded[2]:
        raise ValueError('Invalid signed configuration')


def size_invalid_thx(value):
    return value != '17004261'


class OriginalUnavailable(OSError):
    def __init__(self,status):
        self.status=status
        super().__init__(f'Unexpected original response HTTP {status}')


# A bounded maintenance observation, not a blacklist or authorization source.
UPSTREAM_MISS_TTL=300
UPSTREAM_MISS_LIMIT=512
UPSTREAM_MISS_FILE='upstream_misses.json'


def maintenance_miss(url,root=None):
    if not isinstance(url,str) or len(url)>1024 or not url.isascii(): return None
    try:
        p=static_base(url)
        if not p or p.query: return None
        f=(ROOT if root is None else root)/UPSTREAM_MISS_FILE
        if f.is_symlink() or not f.is_file() or f.stat().st_size>256*1024: return None
        with f.open('rb') as stream: raw=stream.read(256*1024+1)
        if len(raw)>256*1024:return None
        rows=json.loads(raw)
        if not isinstance(rows,dict) or len(rows)>UPSTREAM_MISS_LIMIT:return None
        rec=rows.get(url)
        if not isinstance(rec,dict) or set(rec)!={'status','observed'}:return None
        status,stamp=rec['status'],rec['observed']
        if type(status) is int and status in (404,410) and type(stamp) in (int,float) and 0<=time.time()-stamp<UPSTREAM_MISS_TTL:
            return status
    except (OSError,ValueError,TypeError,AttributeError,OverflowError):pass
    return None


def fetch_package(url, *, declared_filter=False):
    if url in FILTER_INDEX_URLS and not declared_filter:
        raise OSError('Filtered index requires verified literal source declaration')
    p = package_url(url)
    # Only approved original HTTPS CDNs are permitted.
    if p is None or p.scheme != 'https' or p.netloc not in PACKAGE_HOSTS:
        raise OSError('Unsupported package download URL')
    addresses = {ipaddress.ip_address(a[4][0]) for a in resolvers.getaddrinfo(p.netloc, 443, type=socket.SOCK_STREAM)}
    if not addresses or not all(a.is_global for a in addresses):
        raise OSError('CDN redirected or not public')
    path = package_path(url)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + '.' + secrets.token_hex(6) + '.part')
    conn = http.client.HTTPSConnection(p.netloc, timeout=30, context=ssl.create_default_context())
    resolvers.pin(conn)
    try:
        conn.connect()
        if not ipaddress.ip_address(conn.sock.getpeername()[0]).is_global:
            raise OSError('Nonpublic peer')
        conn.request('GET', p.path + ('?' + p.query if p.query else ''), headers={'Accept-Encoding':'identity', 'Origin':METADATA_ORIGIN, 'User-Agent':USER_AGENT})
        r = farm_maintenance.upstream_response(conn)
        # Preserve the observed redirect body without following the HTTP destination.
        expected_status = 301 if url == APP_LAUNCHER_REDIRECT else 200
        if r.status in (404,410) and expected_status==200:
            raise OriginalUnavailable(r.status)
        if r.status != expected_status or r.getheader('Content-Encoding','identity').lower() != 'identity':
            raise OSError(f'Unexpected original response HTTP {r.status}')
        if url == APP_LAUNCHER_REDIRECT and r.getheader('Location') != APP_LAUNCHER_LOCATION:
            raise ValueError('App Launcher redirect destination differs from observed original')
        headers = original_headers(r)
        is_app = p.netloc == APP_HOST
        content_type = r.getheader('Content-Type', '')
        if (optional_metadata(url) or url in RELEASE_NOTE_HASHES) and (content_type.split(';',1)[0].lower()!='application/json' or r.getheader('Set-Cookie')): raise ValueError('Nonpublic module metadata')
        if url == THX_VIDEO and (content_type.split(';',1)[0].lower()!='video/webm' or r.getheader('Set-Cookie') or size_invalid_thx(r.getheader('Content-Length'))): raise ValueError('Invalid THX media response')
        if is_app and (content_type.split(';', 1)[0].strip().lower() not in app_allowed_mime(p) or r.getheader('Set-Cookie') or not re.fullmatch(r'[A-Za-z0-9!#$&^_.+ /;=\-]+', content_type)):
            raise OSError('Unexpected or nonpublic application response')
        length_header = r.getheader('Content-Length')
        size = int(length_header) if length_header is not None else None
        if (size is None and not is_app) or (size is not None and (not 0 < size <= (resource_limit(url) if is_app else 8*1024**3) or size != EXPECTED.get(url, size))):
            raise OSError('Missing, excessive or mismatched original Content-Length')
        if path.suffix.lower() in AUX_MIME and size is not None and size > MAX_API:
            raise ValueError('Excessive metadata size')
        from operation import reserve
        reserve(ROOT, (size or 0) + 4*1024**2)
        h = hashlib.sha256(); count = 0
        with tmp.open('xb') as f:
            while True:
                chunk = data_farm.downloaded(r.read(1024*1024),'updates','packages')
                if not chunk: break
                count += len(chunk)
                if count > (size if size is not None else resource_limit(url)): raise OSError('Excess response bytes')
                reserve(ROOT, len(chunk) + 4*1024**2)
                h.update(chunk); f.write(chunk)
        if not count or (size is not None and count != size): raise OSError('Incomplete download')
        if is_app and (p.path in APP_JSON_ROUTES or Path(p.path).suffix.lower() in {'.json', '.webmanifest'}):
            if not isinstance(json.loads(tmp.read_bytes()), (dict, list)):
                raise ValueError('Invalid application JSON document')
        if is_app and p.path == APP_SIGNED_FLAGS_PATH:
            validate_signed_flags(tmp.read_bytes())
        if is_app or url == THX_VIDEO or url in RELEASE_NOTE_HASHES:
            validate_static_bytes(url,tmp.read_bytes())
        if p.path.lower().endswith('.svg'):
            import activation
            activation.validate_asset(url,tmp.read_bytes())
        validate_vendor_digest(url, h.hexdigest(), headers)
        if path.suffix.lower() in ('.exe','.dll'):
            with tmp.open('rb') as f:
                if f.read(2) != b'MZ': raise OSError('Invalid executable signature')
        if path.suffix.lower() in AUX_MIME:
            body = tmp.read_bytes()
            if path.suffix.lower() == '.json':
                if not isinstance(json.loads(body), (dict, list)):
                    raise ValueError('Invalid CDN JSON document')
            else:
                if re.search(rb'<!\s*(?:DOCTYPE|ENTITY)', body, re.I) or b'\x00' in body:
                    raise ValueError('Unsupported XML encoding or declaration')
                ET.fromstring(body)
        if static_managed(url) and package_valid(url):
            archive_static(url)
        os.replace(tmp, path)
        etag = r.getheader('ETag')
        if etag and not re.fullmatch(r'(?:W/)?"[\x21\x23-\x7e]*"', etag): etag = None
        PACKAGES[url] = {'bytes':count,'sha256':h.hexdigest(),'etag':etag,'source':url}
        if url == APP_LAUNCHER_REDIRECT:
            PACKAGES[url].update(status=301, location=APP_LAUNCHER_LOCATION)
        if is_app or optional_metadata(url) or url == THX_VIDEO:
            PACKAGES[url]['content_type'] = content_type
        if url in MODULES:
            PACKAGES[url].update(expected_bytes=MODULES[url][0], vendor_sha256=MODULES[url][1])
        PACKAGES[url] = metadata_record(url, PACKAGES[url], headers)
        atomic_write(PACKAGE_INDEX, json.dumps(PACKAGES, indent=2, sort_keys=True).encode())
        logger.info('PACKAGE | DOWNLOADED | %s | %d bytes | SHA256=%s',url,count,h.hexdigest())
        if lighting_manifest_ids(url): capture_package(url)
    finally:
        conn.close(); tmp.unlink(missing_ok=True)


def preload_dynamic_package_records():
    """Validate cached declarations before any stage can rewrite the package index."""
    if not PACKAGE_INDEX.is_file():
        return
    previous = json.loads(PACKAGE_INDEX.read_text(encoding='utf-8'))
    if not isinstance(previous, dict):
        raise ValueError('Invalid package integrity index')
    PACKAGES.update({k:v for k,v in previous.items() if package_url(k) and isinstance(v, dict)})
    for u in (OPTIONAL_INDEX, HAPTIC_INDEX, *sorted(k for k in previous if optional_metadata(k) and k != OPTIONAL_INDEX)):
        if package_valid(u):
            inspect_static(u, package_path(u).read_bytes())
    # Workers and their preserved precache imports must be read BEFORE any
    # package index rewrite drops not-yet-declared revision-qualified records.
    # Re-admit records only after original source validation and declaration parsing.
    declarations=sorted(u for u in PACKAGES if not urlsplit(u).query and static_managed(u) and
        (u==SHARED_INDEX or urlsplit(u).path.endswith(('/sw.js','/service-worker.js')) or
         re.fullmatch(r'precache-manifest\.[0-9a-fA-F]{8,128}\.js',Path(urlsplit(u).path).name)))
    for u in declarations:
        try:
            if PACKAGES[u].get('source')==u and shared_current(u) and package_path(u).stat().st_size<=UI_JS_LIMIT:
                inspect_static(u,package_path(u).read_bytes())
        except (OSError,ValueError,TypeError):
            logger.warning('PACKAGE | PRELOAD DECLARATION DEFERRED | %s',u)
    PACKAGES.update({k:v for k,v in previous.items() if package_url(k) and isinstance(v, dict)})
    logger.info('PACKAGE | PRELOAD | admitted=%d | haptic_declarations=%d', len(PACKAGES), len(HAPTIC_HASHES))


def register_primary_installers(urls, provenance=None):
    """Register only explicitly classified primary installers, not arbitrary EXEs."""
    for url in sorted(set(urls)):
        if primary_application(url):
            capture_package(url, provenance)


RETRY_EVIDENCE_SECONDS = 86400
RETRY_EVIDENCE_LIMIT = 4096
PACKAGE_UNAVAILABLE_FILE = 'package_unavailable.json'


def read_retry_evidence(path):
    try:
        if path.is_symlink() or path.stat().st_size > 2*1024**2:
            return {}
        data = json.loads(path.read_text(encoding='utf-8'))
        return data if isinstance(data,dict) else {}
    except (OSError,ValueError,TypeError):
        return {}


def retry_evidence_current(row, reasons, now=None):
    if not isinstance(row,dict) or not isinstance(row.get('reason'),str) or row['reason'] not in reasons:
        return False
    observed=row.get('observed')
    return type(observed) in (int,float) and 0 <= (time.time() if now is None else now)-observed < RETRY_EVIDENCE_SECONDS


def package_unavailable_reason(exc):
    if isinstance(exc,OriginalUnavailable) and exc.status in (404,410):
        return 'upstream_'+str(exc.status)
    if str(exc)=='Unexpected original response HTTP 403':return 'upstream_403'
    if str(exc)=='Unexpected or nonpublic application response':return 'unvalidated_public_response'
    return None


def acquisition_holds(candidates):
    import recovery
    return recovery.acquisition_holds(candidates)


def preserve_packages():
    candidates = {u for u in QUEUE if package_url(u)} | KNOWN_ADDITIONAL | {u for u in EXPECTED if package_url(u)}
    if PACKAGE_INDEX.is_file():
        try:
            old = json.loads(PACKAGE_INDEX.read_text(encoding='utf-8'))
            if isinstance(old, dict):
                PACKAGES.update({k:v for k,v in old.items() if package_url(k) and isinstance(v, dict)})
                for u in list(PACKAGES):
                    if static_managed(u) and not urlsplit(u).query and urlsplit(u).path.endswith(('/sw.js','/service-worker.js')) and package_valid(u):
                        inspect_static(u,package_path(u).read_bytes())
                PACKAGES.update({k:v for k,v in old.items() if package_url(k) and isinstance(v,dict)})
                for u in list(PACKAGES):
                    if lighting_manifest_ids(u) and package_valid(u): capture_package(u)
        except (OSError, ValueError) as exc:
            logger.warning('PACKAGE | index unreadable | %s', exc)
    counts = dict(downloaded=0, reused=0, missing=0)
    app_counts = dict(downloaded=0, reused=0, missing=0)
    online = {}
    metadata_counts = dict(recovered=0, deferred=0, current=0, replaced=0)
    evidence_path=ROOT/PACKAGE_UNAVAILABLE_FILE
    retry=read_retry_evidence(evidence_path)
    held=acquisition_holds(candidates)
    unavailable={};retry_reasons={'upstream_403','upstream_404','upstream_410','unvalidated_public_response'}
    for url in sorted(candidates):
        if static_managed(url):
            continue
        if managed_manifest(url) or url == 'https://apps.razer.com/chroma-app/dashboard/manifests':
            continue
        is_application = urlsplit(url).netloc == APP_HOST
        try:
            valid = package_valid(url)
            host = urlsplit(url).netloc
            import usage
            if not valid and (url in held or not usage.wanted(url)):
                counts['missing']+=1
                if is_application:app_counts['missing']+=1
                continue
            if is_application and not valid and retry_evidence_current(retry.get(url),retry_reasons):
                counts['missing']+=1;app_counts['missing']+=1
                if len(unavailable)<RETRY_EVIDENCE_LIMIT:unavailable[url]={k:retry[url][k] for k in ('reason','observed')}
                continue
            if url == SIGNED_FLAGS_URL and valid and PACKAGES[url].get('embedded_backup'):
                # Prefer a fresh original on the next online startup, not synthetic metadata.
                try:
                    if public_cdn(host):
                        fetch_package(url)
                        counts['downloaded'] += 1
                        app_counts['downloaded'] += 1
                        continue
                except (OSError, ValueError, http.client.HTTPException) as exc:
                    logger.info('APPLICATION | BACKUP RETAINED | %s | %s', url, exc)
                counts['reused'] += 1
                app_counts['reused'] += 1
                continue
            needs_metadata = valid and PACKAGES[url].get('metadata_version') != 1 and usage.wanted(url)
            if (not valid or needs_metadata) and host not in online:
                try:
                    online[host] = public_cdn(host)
                except (OSError, ValueError) as exc:
                    online[host] = False
                    logger.info('PACKAGE | DNS unavailable | %s | %s', host, exc)
                logger.info('PACKAGE | %s | original CDN access=%s', host, 'public DNS; attempting HTTPS' if online[host] else 'unavailable/redirected; no downloads')
            if needs_metadata:
                if online[host]:
                    try:
                        if refresh_package_metadata(url):
                            metadata_counts['recovered'] += 1
                        else:
                            # Confirmed mismatch: invalidate old record before recovering bytes.
                            PACKAGES.pop(url, None)
                            atomic_write(PACKAGE_INDEX, json.dumps(PACKAGES, indent=2, sort_keys=True).encode())
                            valid = False
                            metadata_counts['replaced'] += 1
                            logger.warning('METADATA | OBJECT CHANGED | %s', url)
                    except (OSError, ValueError, http.client.HTTPException) as exc:
                        metadata_counts['deferred'] += 1
                        logger.info('METADATA | DEFERRED | %s | %s', url, exc)
                else:
                    metadata_counts['deferred'] += 1
                    logger.info('METADATA | DEFERRED | %s | CDN redirected or unavailable', url)
            elif valid:
                metadata_counts['current'] += 1
            if valid:
                counts['reused'] += 1
                if is_application: app_counts['reused'] += 1
                logger.info('PACKAGE | REUSED | %s', url)
                continue
            if not online[host]:
                counts['missing'] += 1
                if is_application: app_counts['missing'] += 1
                logger.info('PACKAGE | DEFERRED | %s | CDN redirected or unavailable', url)
                continue
            fetch_package(url)
            counts['downloaded'] += 1
            if is_application: app_counts['downloaded'] += 1
        except (OSError, ValueError, ET.ParseError, http.client.HTTPException) as exc:
            counts['missing'] += 1
            if is_application:
                app_counts['missing'] += 1
                reason=package_unavailable_reason(exc)
                if reason and len(unavailable)<RETRY_EVIDENCE_LIMIT:unavailable[url]={'reason':reason,'observed':time.time()}
            logger.info('PACKAGE | NOT PRESERVED | %s | %s', url, exc)
    if unavailable or evidence_path.exists():
        atomic_write(evidence_path,json.dumps(unavailable,sort_keys=True,separators=(',',':')).encode())
    logger.info('APP LAUNCHER | SUMMARY | redirect=%s | html=%s | verified_html_aliases=%d | observed_html_fallbacks=%d | scoped_dependencies_verified=%d/%d (runtime not tested)',
                'preserved' if package_valid(APP_LAUNCHER_REDIRECT) else 'missing',
                'preserved' if package_valid(APP_LAUNCHER_ROOT) else 'missing',
                1 if package_valid(APP_LAUNCHER_ROOT) else 0,
                len(APP_LAUNCHER_FALLBACKS) if package_valid(APP_LAUNCHER_ROOT) else 0,
                sum(package_valid(u) for u in APP_LAUNCHER_RESOURCES), len(APP_LAUNCHER_RESOURCES))
    logger.info('METADATA | SUMMARY | %s', ' | '.join(f'{k}={v}' for k,v in metadata_counts.items()))
    logger.info('APPLICATION | SUMMARY | candidates=%d | %s', sum(app_counts.values()), ' | '.join(f'{k}={v}' for k,v in app_counts.items()))
    logger.info('PACKAGE | SUMMARY | captured=%d | known_additional=%d | candidates=%d | %s', sum(bool(package_url(u)) for u in QUEUE), len(KNOWN_ADDITIONAL), len(candidates), ' | '.join(f'{k}={v}' for k,v in counts.items()))


def managed_manifest(url):
    p = urlsplit(url)
    return (p.scheme == 'https' and p.netloc == APP_HOST and not p.query and not p.fragment and
            any(p.path == '/' + root + '/installer-manifest.json' or
                re.fullmatch('/' + re.escape(MANIFEST_BASES[root]) + r'/manifest-[0-9]+(?:\.[0-9]+){1,5}\.json', p.path)
                for root in MANIFEST_ROOTS))


def manifest_dependencies(url, body):
    if not managed_manifest(url) or len(body) > 2 * 1024 * 1024:
        raise ValueError('Unsupported manifest')
    data = json.loads(body)
    if not isinstance(data, dict):
        raise ValueError('Manifest must be a JSON object')
    jws = data.get('jws', {}).get('integrity', '')
    if not isinstance(jws, str) or not jws.startswith('sha256-') or len(_decode_wire(jws[7:], validate=True)) != 32:
        raise ValueError('Invalid manifest JWS integrity declaration')
    if url.endswith('/installer-manifest.json'):
        root = urlsplit(url).path.lstrip('/').removesuffix('/installer-manifest.json')
        if data.get('baseURL') != MANIFEST_BASES[root]:
            raise ValueError('Unexpected manifest baseURL')
        archive = data.get('archive', [])
        if not isinstance(archive, list) or len(archive) > 128:
            raise ValueError('Invalid manifest archive')
        children = []
        for entry in [data['latest'], *archive]:
            version = entry['version']
            if not isinstance(version, str) or not re.fullmatch(r'[0-9]+(?:\.[0-9]+){1,5}', version) or entry['url'] != 'manifest-' + version + '.json':
                raise ValueError('Invalid version manifest reference')
            children.append('https://' + APP_HOST + '/' + data['baseURL'] + '/' + entry['url'])
        return list(dict.fromkeys(children)), {}
    resources = data.get('resources')
    if resources == [] and {'https://apps.razer.com/alisha/manifests/manifest-1.0.0.json': '412570a6ec93b402aeffd733799e3897a60319cd987a6f554c95a8af727f2e9c', 'https://apps.razer.com/synapse/alexa/manifests/manifest-1.0.0.json': '412570a6ec93b402aeffd733799e3897a60319cd987a6f554c95a8af727f2e9c', 'https://apps.razer.com/feedback/manifests/manifest-1.1.75.json': '412570a6ec93b402aeffd733799e3897a60319cd987a6f554c95a8af727f2e9c', 'https://apps.razer.com/profile-migration/manifests/manifest-1.0.0.json': '412570a6ec93b402aeffd733799e3897a60319cd987a6f554c95a8af727f2e9c', 'https://apps.razer.com/synapse/macro/manifests/manifest-1.0.0.json': '7a3cc4e879e60632223c7a9608ec8073d206e9b638b7556592ccacde516af583', 'https://apps.razer.com/synapse/profiles/manifests/manifest-1.0.0.json': '4780a0a9d617897bf4cafb50130e996101f6d00d72d921fee43da298cbd9f597'}.get(url) == hashlib.sha256(body).hexdigest():
        return [], {}
    if not isinstance(resources, list) or not resources or len(resources) > 1024:
        raise ValueError('Invalid manifest resources')
    modules = {}
    for r in resources:
        u, size, digest = r['url'], r['size'], r['sha256'].lower()
        p = package_url(u)
        if p is None or p.netloc != 'app-assets.razer.com' or Path(p.path).suffix.lower() not in {'.exe','.dll','.msix','.msi','.cab','.zip','.msixbundle','.msp','.7z'}:
            raise ValueError('Unsupported public module reference')
        if type(size) is not int or not 0 < size <= 8*1024**3 or not re.fullmatch(r'[a-f0-9]{64}',digest) or r['integrity'] != 'sha256-' + _encode_wire(bytes.fromhex(digest)).decode():
            raise ValueError('Invalid module size or integrity')
        item = (size,digest)
        if modules.get(u,item) != item or MODULES.get(u,item) != item:
            raise ValueError('Conflicting module declaration for exact URL')
        modules[u] = item
    return [], modules


def local_historical_manifest(url):
    digest = MANIFEST_HASHES.get(urlsplit(url).path.lstrip('/'))
    if not digest:
        raise OSError('No known historical manifest checksum')
    folder = MANIFEST_ARCHIVE / hashlib.sha256(url.encode()).hexdigest() / digest
    path = folder / 'original.json'
    if not path.is_file() or path.stat().st_size > 2 * 1024 * 1024:
        raise OSError('Historical manifest not present locally')
    body = path.read_bytes()
    if hashlib.sha256(body).hexdigest() != digest:
        raise ValueError('Local historical manifest checksum mismatch')
    manifest_dependencies(url, body)
    return body, dict(bytes=len(body), sha256=digest, source=url,
                      content_type='application/json', etag=None, local_history=True)


def original_manifest(url):
    # Stage bytes without modifying an existing active manifest or its index.
    if not managed_manifest(url) or not public_cdn(APP_HOST):
        raise OSError('Original manifest CDN unavailable/redirected')
    conn = http.client.HTTPSConnection(APP_HOST, timeout=30, context=ssl.create_default_context())
    resolvers.pin(conn)
    try:
        conn.connect()
        if not ipaddress.ip_address(conn.sock.getpeername()[0]).is_global:
            raise OSError('Nonpublic peer')
        conn.request('GET',urlsplit(url).path,headers={'Accept-Encoding':'identity','User-Agent':USER_AGENT})
        r=farm_maintenance.upstream_response(conn)
        if r.status != 200 or r.getheader('Content-Encoding','identity').lower() != 'identity' or r.getheader('Set-Cookie'):
            raise OSError(f'Unexpected original manifest response HTTP {r.status}')
        headers=original_headers(r)
        if headers.get('Content-Type','').split(';',1)[0].lower() not in app_allowed_mime(urlsplit(url)):
            raise ValueError('Unexpected manifest Content-Type')
        body=data_farm.downloaded(r.read(2*1024*1024+1),'updates','manifests')
        length=r.getheader('Content-Length')
        if length is not None and int(length)!=len(body):
            raise OSError('Incomplete manifest')
        manifest_dependencies(url,body)
        digest=hashlib.sha256(body).hexdigest()
        return body,metadata_record(url,dict(bytes=len(body),sha256=digest,source=url,etag=None,content_type=headers['Content-Type']),headers)
    finally:
        conn.close()


def archive_manifest(url, item):
    body,record=item
    digest=hashlib.sha256(body).hexdigest()
    if digest != record['sha256']:
        raise ValueError('Manifest archive digest mismatch')
    path=MANIFEST_ARCHIVE / hashlib.sha256(url.encode()).hexdigest() / digest
    atomic_write(path / 'original.json',body)
    atomic_write(path / 'metadata.json',json.dumps(record,sort_keys=True,indent=2).encode())


def cached_manifest(url):
    if package_valid(url):
        body=package_path(url).read_bytes()
        manifest_dependencies(url,body)
        return body,dict(PACKAGES[url])
    return None


def activate_manifest_set(staged):
    # Preserve old bytes before promotion; children first, root last.
    for url,item in staged.items():
        old=cached_manifest(url)
        if old: archive_manifest(url,old)
        archive_manifest(url,item)
    # Persist each record after writing; startup recovery can restore local historical
    # originals if a process interruption occurs. No claim of multi-file atomicity.
    for url in sorted(staged,key=lambda u:u.endswith('/installer-manifest.json')):
        body,record=staged[url]
        atomic_write(package_path(url),body)
        PACKAGES[url]=record
        atomic_write(PACKAGE_INDEX,json.dumps(PACKAGES,indent=2,sort_keys=True).encode())
        logger.info('MANIFEST | ACTIVE | %s | SHA256=%s',url,record['sha256'])


def preserve_manifests():
    try: online=public_cdn(APP_HOST)
    except (OSError,ValueError): online=False
    for root in MANIFEST_ROOTS:
        top='https://' + APP_HOST + '/' + root + '/installer-manifest.json'
        import usage
        if not usage.wanted(top):continue
        for mode in (('online','local','history') if online and REFRESH_RESOURCES else ('local','online','history') if online else ('local','history')):
            try:
                def obtain(url):
                    if mode=='online': return original_manifest(url)
                    if mode=='local':
                        item=cached_manifest(url)
                        if item is None: raise OSError('No verified local manifest')
                        return item
                    return local_historical_manifest(url)
                staged={top:obtain(top)}
                children,_=manifest_dependencies(top,staged[top][0])
                modules={}
                for url in children:
                    logger.info('MANIFEST | CHILD | %s | mode=%s',url,mode)
                    staged[url]=obtain(url)
                    _,entries=manifest_dependencies(url,staged[url][0])
                    for u,entry in entries.items():
                        if modules.get(u,entry)!=entry: raise ValueError('Conflicting snapshot module')
                        modules[u]=entry
                for url,item in staged.items(): archive_manifest(url,item)
                MODULES.update(modules); EXPECTED.update({u:e[0] for u,e in modules.items()})
                OBSERVED_MODULE_URLS.update(modules); KNOWN_ADDITIONAL.update(modules)
                for child in children:
                    _, declared = manifest_dependencies(child, staged[child][0])
                    for resource in json.loads(staged[child][0]).get('resources',[]):
                        u = resource['url']
                        if u in declared:
                            capture_package(u, 'Manifest declared' if child == children[0] else 'Archived version', resource.get('resourceVersion'))
                missing=[]
                held=acquisition_holds(modules)
                for u in sorted(modules):
                    if package_valid(u): continue
                    try:
                        if u not in held and usage.device_wanted(u) and public_cdn(urlsplit(u).netloc): fetch_package(u)
                    except (OSError,ValueError,http.client.HTTPException) as exc:
                        logger.info('MANIFEST | MODULE DEFERRED | %s | %s',u,exc)
                    if not package_valid(u): missing.append(u)
                if missing and mode!='history':
                    raise OSError(f'{len(missing)} module dependencies unavailable; not promoting snapshot')
                if missing:
                    # Keep an existing valid local root rather than replacing it
                    # with an incomplete local historical snapshot.
                    if cached_manifest(top):
                        logger.warning('MANIFEST | RETAINED | %s | historical dependencies missing=%d',top,len(missing))
                        break
                    logger.warning('MANIFEST | INCOMPLETE LOCAL HISTORY | %s | missing=%d',top,len(missing))
                activate_manifest_set(staged)
                logger.info('MANIFEST | SNAPSHOT | %s | mode=%s | manifests=%d | modules=%d | missing=%d',root,mode,len(staged),len(modules),len(missing))
                break
            except (OSError,ValueError,KeyError,TypeError,AttributeError,http.client.HTTPException) as exc:
                logger.info('MANIFEST | SNAPSHOT DEFERRED | %s | mode=%s | %s',root,mode,exc)
        # Publish only a validated original parent if no coherent set was available.
        # Keep existing valid parent unchanged; children remain independently unresolved.
        try:
            if not cached_manifest(top):
                try:
                    item = local_historical_manifest(top)
                except (OSError, ValueError):
                    if not online:
                        raise
                    item = original_manifest(top)
                activate_manifest_set({top:item})
                logger.warning('MANIFEST | PARENT ONLY | %s | child/module coverage incomplete',top)
        except (OSError,ValueError,KeyError,TypeError,AttributeError) as exc:
            logger.info('MANIFEST | PARENT DEFERRED | %s | %s',top,exc)


API_HOSTS = set(TLS_HOSTS) - PACKAGE_HOSTS


API_INDEX = RESOURCE_ROOT / 'api_integrity.json'


API_RECORDS = {}


MAX_API = 16 * 1024 * 1024


API_FIELDS = {'os', 'osver', 'arch', 'mfr', 'model', 'sku', 'l'}


def static_managed(url):
    if url in FILTER_INDEX_URLS: return True
    if url in STATIC_KNOWN or optional_metadata(url) or url in HAPTIC_HASHES or url == THX_VIDEO or url in RELEASE_NOTE_HASHES: return True
    p = static_base(url)
    return bool(p and not managed_manifest(p._replace(query='').geturl()) and p.path != APP_SIGNED_FLAGS_PATH and p.path not in APP_JSON_ROUTES)


def archive_static(url):
    if not package_valid(url): return
    record = PACKAGES[url]
    dest = STATIC_ARCHIVE / hashlib.sha256(url.encode()).hexdigest() / record['sha256']
    atomic_write(dest / 'original.resource', package_path(url).read_bytes())
    atomic_write(dest / 'metadata.json', json.dumps(record, sort_keys=True, indent=2).encode())


def restore_local_static(url):
    digest, size, headers = STATIC_KNOWN[url]
    folder = STATIC_ARCHIVE / hashlib.sha256(url.encode()).hexdigest() / digest
    path = folder / 'original.resource'
    if not path.is_file() or path.stat().st_size != size:
        return False
    body = path.read_bytes()
    if hashlib.sha256(body).hexdigest() != digest:
        return False
    if headers.get('Content-Type','').split(';')[0] not in (app_allowed_mime(urlsplit(url)) if urlsplit(url).netloc==APP_HOST else {'application/json'}):
        raise ValueError('Invalid historical MIME')
    validate_vendor_digest(url,digest,headers)
    validate_static_bytes(url,body)
    atomic_write(package_path(url),body)
    PACKAGES[url] = metadata_record(url,dict(bytes=size,sha256=digest,source=url,local_history=True),headers)
    atomic_write(PACKAGE_INDEX,json.dumps(PACKAGES,sort_keys=True,indent=2).encode())
    logger.info('STATIC | LOCAL HISTORY | %s | %d bytes',url,size)
    return True


class StaticHTMLParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True); self.refs=[]
    def handle_starttag(self, tag, attrs):
        a=dict(attrs)
        if tag in ('script','img','source','video','audio','iframe') and a.get('src'): self.refs.append(a['src'])
        if tag=='link' and a.get('href') and set((a.get('rel') or '').lower().split()) & {'stylesheet','preload','modulepreload','icon','manifest','shortcut'}: self.refs.append(a['href'])


def register_static_ref(source, ref, revision=None):
    if not isinstance(ref,str) or len(ref)>2048: return None
    try:
        raw=urljoin(source,ref); p=urlsplit(raw)
        if p.query or p.fragment or p.netloc!=APP_HOST: return None
        url=p._replace(path=quote(unquote(p.path),safe='/@+._-')).geturl()
        scope=observed_ui_scope(urlsplit(source).path)
        if scope and not (p.path.startswith(scope) or p.path.startswith('/synapse/assets/') or url in STATIC_DISCOVERED): return None
        if not static_base(url) or not static_managed(url): return None
        if len(STATIC_DISCOVERED)>=10000 and url not in STATIC_DISCOVERED: return None
        STATIC_DISCOVERED.add(url)
        if isinstance(revision,str) and re.fullmatch(r'[A-Fa-f0-9]{1,128}',revision):
            STATIC_REVISIONS.setdefault(url,set()).add(revision)
        return url
    except (ValueError,UnicodeError): return None


# Only literal same-scope static media references from bounded original JS.
# Webpack public-path literals are relative to the application root, not the
# script directory. Do not infer dynamic names or execute JavaScript.
UI_MEDIA_LITERAL = re.compile(rb"[\"']((?:/[A-Za-z0-9_./@+-]{1,180}/)?(?:\./)?static/media/[A-Za-z0-9_@+.-]{1,220}\.(?:gif|png|jpe?g|webp|avif|svg|ico|woff2?|ttf|eot|wav|mp4|webm))[\"']",re.I)
UI_JS_LIMIT = 4 * 1024**2


def inspect_ui_media(source, body, scope):
    if not scope or len(body)>UI_JS_LIMIT: return
    base='https://'+APP_HOST+scope
    for match in UI_MEDIA_LITERAL.finditer(body):
        ref=match.group(1).decode('ascii')
        if ref.startswith('/'):
            if not ref.startswith(scope+'static/media/'): continue
        else:
            ref=ref.removeprefix('./')
        register_static_ref(base,ref)


# Read original verified source on the host; no arbitrary client values are
# captured. A literal key is evidence, not permission to serve an alias.
INDEX_SOURCE_LITERAL = re.compile(rb'/synapse/assets/index\.json\?([A-Za-z][A-Za-z0-9_]{0,23})=')
INDEX_SOURCE_PRIVATE = re.compile(r'auth|token|session|password|secret|credential|account|device|serial|user|cookie|key',re.I)

def asset_index_source_evidence(body):
    if len(body)>UI_JS_LIMIT: return set()
    return {m.group(1).decode('ascii') for m in INDEX_SOURCE_LITERAL.finditer(body)
            if not INDEX_SOURCE_PRIVATE.search(m.group(1).decode('ascii'))}


def declared_asset_filters(body):
    if len(body)>UI_JS_LIMIT: return set()
    found=set()
    for m in re.finditer(rb"([\"'`])((?:https://apps\.razer\.com)?/synapse/assets/index\.json\?filter=[A-Za-z0-9_/.-]{1,128})\1",body):
        target=m.group(2).decode('ascii')
        url=target if target.startswith('https://') else 'https://'+APP_HOST+target
        if url in FILTER_INDEX_URLS: found.add(url)
    return found


def preserve_declared_asset_filters(declared, origin_online):
    # Reuse exact verified originals; never synthesize a filtered response from
    # the base index or forward a client-provided query to the original server.
    outcomes={}
    for url in sorted(set(declared) & FILTER_INDEX_URLS):
        try:
            if shared_current(url): outcome='reused'
            elif not origin_online: outcome='deferred'
            else:
                fetch_package(url,declared_filter=True)
                outcome='downloaded' if shared_current(url) else 'deferred'
        except OriginalUnavailable as exc:
            outcome='upstream_'+str(exc.status)
        except (OSError,ValueError,TypeError,http.client.HTTPException):
            outcome='deferred'
        outcomes[url]=outcome
        logger.info('ASSET INDEX | EXACT FILTER | %s | %s',outcome.upper(),url)
    logger.info('ASSET INDEX | EXACT SUMMARY | declared=%d | available=%d | original bytes only; no alias',len(outcomes),sum(v in ('downloaded','reused') for v in outcomes.values()))
    return outcomes


def report_asset_index_sources():
    # Known shared loader plus verified Alisha JS, bounded and read-only.
    candidates=sorted(u for u in PACKAGES if not urlsplit(u).query and
        (u=='https://apps.razer.com/synapse/assets/js/manifest.js' or
         (u.startswith('https://apps.razer.com/alisha/') and urlsplit(u).path.endswith('.js'))))
    # Always prioritize the actual loader, main bundle and background worker;
    # localized chunks must not crowd out these known relevant sources.
    def priority(url):
        path=urlsplit(url).path; name=Path(path).name
        return (0 if path=='/synapse/assets/js/manifest.js' else
                1 if name.startswith('main.') or path.endswith('/compiled-background-worker.js') else
                3 if name.startswith('t-') else 2, url)
    candidates.sort(key=priority)
    inspected=0; names=set(); skipped=0; declared=set(); api_root_sources=0
    for url in candidates[:16]:
        try:
            if not package_valid(url) or package_path(url).stat().st_size>UI_JS_LIMIT:
                skipped+=1; continue
            with package_path(url).open('rb') as f: body=f.read(UI_JS_LIMIT+1)
            if len(body)>UI_JS_LIMIT: skipped+=1; continue
            inspected+=1; names.update(asset_index_source_evidence(body))
            declared.update(declared_asset_filters(body))
            # Evidence only: exact quoted public API root, no request values.
            if re.search(rb"([\"'`])(?:https://apps\.razer\.com)?/api/\1",body):
                api_root_sources+=1
            # Fixed construction categories only; no source snippets or arbitrary selector values.
            forms=set()
            for m in re.finditer(rb'/synapse/assets/index\.json\?filter=',body):
                tail=body[m.end():m.end()+128]
                if tail.startswith(b'${'): forms.add('template_expression')
                elif re.match(rb"[\"\'][ ]*\+",tail): forms.add('concatenation')
                elif re.match(rb"[A-Za-z0-9_./*-]{1,96}[\"\'`]",tail): forms.add('literal_shaped')
                else: forms.add('unresolved')
            if forms:
                logger.info('ASSET INDEX | FILTER SOURCE | %s | construction=%s | values protected',url,','.join(sorted(forms)))
        except (OSError,ValueError,TypeError): skipped+=1
    logger.info('API ROOT | SOURCE EVIDENCE | exact literal documents=%d | no endpoint or response inferred',api_root_sources)
    logger.info('ASSET INDEX | SOURCE EVIDENCE | inspected=%d | skipped=%d | literal keys=%s | no alias',
                inspected,skipped+max(0,len(candidates)-16),','.join(sorted(names)[:12]) or 'none')
    return declared


def inspect_static(source, body):
    global STATIC_ROOTS
    if optional_metadata(source) or source==HAPTIC_INDEX:
        data=json.loads(body)
        if source==OPTIONAL_INDEX:
            if not isinstance(data,list) or len(data)>256: raise ValueError('Invalid module inventory')
            for entry in data:
                if isinstance(entry,dict) and entry.get('type')=='module' and optional_metadata(entry.get('manifestURL','')):
                    STATIC_DISCOVERED.add(entry['manifestURL'])
        elif source==HAPTIC_INDEX:
            name=data.get('file',''); digest=data.get('sha256','')
            if re.fullmatch(r'hapticFolders-v[0-9.]+\.zip',name) and re.fullmatch(r'[a-fA-F0-9]{64}',digest):
                u=urljoin(source,name); HAPTIC_HASHES[u]=digest.lower(); STATIC_DISCOVERED.add(u)
        elif isinstance(data,dict):
            path=data.get('path','')
            if isinstance(path,str) and re.fullmatch(r'/synapse/[a-z][a-z0-9-]{0,63}/',path) and path.split('/')[2] not in {'auth','account','login','user','profile','session','api','oauth','token','identity','sso','callback'}:
                if path not in STATIC_ROOTS: STATIC_ROOTS += (path,)
                APP_PAGES.add(path); STATIC_DISCOVERED.add('https://apps.razer.com'+path)
            for dep in data.get('dependencies',[]):
                if not isinstance(dep,dict) or dep.get('type')!='file': continue
                u=dep.get('url',''); digest=dep.get('sha256',''); size=dep.get('size')
                if isinstance(u,str) and u.startswith('https://app-assets.razer.com/files/synapse/modules/') and package_url(u) and isinstance(size,int) and 0<size<=8*1024**3 and isinstance(digest,str) and re.fullmatch(r'[a-fA-F0-9]{64}',digest):
                    value=(size,digest.lower())
                    if u in MODULES and MODULES[u]!=value: raise ValueError('Conflicting native module integrity')
                    MODULES[u]=value; EXPECTED[u]=size; OBSERVED_MODULE_URLS.add(u); KNOWN_ADDITIONAL.add(u)
                    capture_package(u, 'Manifest declared')
        return
    p=urlsplit(source)
    if p.netloc!=APP_HOST or p.query: return
    scope=observed_ui_scope(p.path)
    if scope and p.path.endswith('/manifest.json'):
        manifest=json.loads(body)
        if not isinstance(manifest,dict): raise ValueError('Invalid UI manifest')
        icons=manifest.get('icons',[])
        if not isinstance(icons,list) or len(icons)>256: raise ValueError('Invalid UI manifest icons')
        for entry in icons:
            if isinstance(entry,dict) and isinstance(entry.get('src'),str): register_static_ref(source,entry['src'])
        # start_url/scope are navigation metadata, not a resource declaration.
    if scope and p.path.endswith(('/sw.js','/service-worker.js')):
        # Literal same-origin precache imports only; no JS execution or external scripts.
        text=body.decode('utf-8',errors='replace')
        for m in re.finditer(r"\bimportScripts\s*\(([^()]{1,2048})\)",text):
            for ref in re.findall(r"['\"]([^'\"]{1,512})['\"]",m.group(1)):
                if re.fullmatch(r'(?:\./)?precache-manifest\.[0-9a-fA-F]{8,128}\.js',ref): register_static_ref(source,ref)
    if scope and re.fullmatch(r'precache-manifest\.[0-9a-fA-F]{8,128}\.js',Path(p.path).name):
        # Support the existing literal CRA/Workbox form without evaluating code.
        m=re.fullmatch(r'self\.__precacheManifest = \(self\.__precacheManifest \|\| \[\]\)\.concat\((\[.*\])\);\s*',body.decode('utf-8'),re.S)
        if m:
            entries=json.loads(m.group(1))
            if not isinstance(entries,list) or len(entries)>10000: raise ValueError('Invalid UI precache inventory')
            declared=set()
            for entry in entries:
                if not isinstance(entry,dict): continue
                ref=register_static_ref(source,entry.get('url'),entry.get('revision'))
                if ref: declared.add(ref)
            WORKER_INVENTORIES.setdefault('https://'+APP_HOST+scope+'service-worker.js',set()).update(declared)
    if p.path.endswith('/') or p.path.endswith('.html'):
        parser=StaticHTMLParser(); parser.feed(body.decode('utf-8',errors='replace'))
        for ref in parser.refs: register_static_ref(source,ref)
    if source == 'https://apps.razer.com/alisha/synapseAssets.json':
        entries = json.loads(body)
        if not isinstance(entries,list) or len(entries)>256:
            raise ValueError('Invalid Synapse asset inventory')
        for ref in entries:
            if not isinstance(ref,str) or not ref.startswith('/synapse/assets/js/') or not register_static_ref(source,ref):
                raise ValueError('Invalid Synapse shared asset reference')
        return
    if source == SHARED_INDEX:
        entries = json.loads(body)
        if not isinstance(entries,list) or len(entries)>10000: raise ValueError('Invalid shared asset index')
        staged={}
        for entry in entries:
            if not isinstance(entry,dict): raise ValueError('Invalid shared asset entry')
            ref=entry.get('url'); rev=entry.get('revision')
            if not isinstance(ref,str) or not ref.startswith('/synapse/assets/') or not isinstance(rev,str) or not re.fullmatch(r'[a-fA-F0-9]{32}',rev): raise ValueError('Invalid shared asset revision')
            u=register_static_ref(source,ref,rev.lower())
            if not u or (u in staged and staged[u]!=rev.lower()): raise ValueError('Invalid or conflicting shared asset path')
            staged[u]=rev.lower()
        SHARED_REVISIONS.clear(); SHARED_REVISIONS.update(staged)
    if scope and p.path.endswith('.js') and not p.path.endswith(('/sw.js','/service-worker.js')):
        inspect_ui_media(source,body,scope)
    if p.path.endswith('.js') and not p.path.endswith(('/sw.js','/service-worker.js')) and p.path.startswith(OPTIONAL_ROOTS):
        text=body.decode('utf-8',errors='replace')
        for m in re.finditer(r'''[\"']((?:/synapse/|/chroma-app/|/rz-app-menu/|\.\.?/|static/)[A-Za-z0-9_./@+%-]{1,300}\.(?:js|css|svg|png|jpg|webp|json|woff2?|ico))[\"']''',text):
            ref=m.group(1)
            scope=next((root for root in OPTIONAL_ROOTS if p.path.startswith(root)),None)
            if ref.startswith('static/') and scope:
                register_static_ref('https://'+APP_HOST+scope,ref)
            elif ref.startswith('/'):
                register_static_ref(source,ref)
            # Relative strings inside JS are not necessarily URL references;
            # use the exact service-worker inventory instead of guessing.
    if p.path.endswith('.css'):
        text=body.decode('utf-8',errors='replace')
        for m in re.finditer(r"url\(\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s)]+))\s*\)",text,re.I):
            register_static_ref(source,next(x for x in m.groups() if x is not None))
    if source == SOPHIE_LITE_PRECACHE or (source in APP_LAUNCHER_RESOURCES and '/precache-manifest.' in source):
        text = body.decode('utf-8')
        match = re.fullmatch(r'self\.__precacheManifest = \(self\.__precacheManifest \|\| \[\]\)\.concat\((\[.*\])\);\s*', text, re.S)
        if not match:
            raise ValueError('Invalid Sophie Lite precache manifest')
        entries = json.loads(match.group(1))
        if not isinstance(entries, list) or not entries or len(entries) > 10000:
            raise ValueError('Invalid Sophie Lite precache inventory')
        declared = set()
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != {'url', 'revision'}:
                raise ValueError('Invalid Sophie Lite precache record')
            ref, rev = entry['url'], entry['revision']
            if not isinstance(ref, str) or not ref.startswith('./') or not isinstance(rev, str) or not re.fullmatch(r'[0-9a-f]{20}|[0-9a-f]{32}', rev):
                raise ValueError('Invalid Sophie Lite precache declaration')
            url = register_static_ref(source, ref, rev)
            if not url or not url.startswith(source.rsplit('/',1)[0]+'/') or url in declared:
                raise ValueError('Invalid or duplicate Sophie Lite resource')
            declared.add(url)
        WORKER_INVENTORIES[source.rsplit('/',1)[0]+'/service-worker.js'] = declared
        return
    if source in APP_LAUNCHER_RESOURCES and source.endswith('/service-worker.js'):
        if b'./precache-manifest.68c93aaf0f468c3b82d475f6981072a4.js' not in body:
            raise ValueError('Unexpected App Launcher precache import')
        register_static_ref(source, './precache-manifest.68c93aaf0f468c3b82d475f6981072a4.js')
        WORKER_INVENTORIES.setdefault(source, set())
        return
    if source == SOPHIE_LITE_WORKER:
        if b'./precache-manifest.98a3e09c733b727eae2f604580705351.js' not in body:
            raise ValueError('Unexpected Sophie Lite precache import')
        register_static_ref(source, './precache-manifest.98a3e09c733b727eae2f604580705351.js')
        WORKER_INVENTORIES.setdefault(source, set())
        return
    if p.path.endswith(('/sw.js','/service-worker.js')):
        # Match literal precache records in either key order; never execute JS.
        text=body.decode('utf-8',errors='replace')
        declared=set()
        for obj in re.finditer(r'\{[^{}]{1,2048}\}',text):
            entry=obj.group()
            u=re.search(r"""(?:^|[,\{])\s*['"]?url['"]?\s*:\s*(['"])([^'"]+)\1""",entry)
            r=re.search(r"""(?:^|[,\{])\s*['"]?revision['"]?\s*:\s*(?:(['"])([^'"\\]{1,256})\1|null)""",entry)
            if u and r:
                ref=register_static_ref(source,u.group(2),r.group(2))
                if ref: declared.add(ref)
        if scope: WORKER_INVENTORIES.setdefault(source,set()).update(declared)
        else: WORKER_INVENTORIES[source]=declared


def static_revision_lookup(url):
    p=static_base(url)
    if not p or not p.query: return None
    if PACKAGES.get(url,{}).get('source')==url and shared_current(url): return url
    base=p._replace(query='').geturl(); rev=p.query.split('=',1)[1].lower()
    # Exact origin-tested alias, pinned to observed SHA-256. No other revision is exempt.
    if url in ORIGIN_REVISION_ALIASES:
        for candidate in (base, base.removesuffix('index.html')):
            if package_valid(candidate) and PACKAGES[candidate]['sha256']==ORIGIN_REVISION_ALIASES[url]:
                return candidate
        return None
    # Only alias a declared 32-hex revision when the bytes actually match MD5.
    # Other revision schemes need a separately preserved original response.
    if len(rev)==32:
        candidates = (base, 'https://apps.razer.com/natalie/') if base == 'https://apps.razer.com/natalie/index.html' else (base,)
        for candidate in candidates:
            if package_valid(candidate) and hashlib.md5(package_path(candidate).read_bytes(),usedforsecurity=False).hexdigest()==rev: return candidate
    return None


def recover_archived_revision(url):
    p=static_base(url)
    if not p or not p.query: return False
    revision=p.query.split('=',1)[1].lower()
    if len(revision)!=32: return False
    base=p._replace(query='').geturl()
    root=STATIC_ARCHIVE / hashlib.sha256(base.encode()).hexdigest()
    if not root.is_dir(): return False
    for folder in sorted(root.iterdir()):
        if not folder.is_dir() or not re.fullmatch(r'[a-f0-9]{64}',folder.name): continue
        try:
            body=(folder/'original.resource').read_bytes()
            record=json.loads((folder/'metadata.json').read_text(encoding='utf-8'))
            if record.get('source')!=base or record.get('sha256')!=folder.name or record.get('bytes')!=len(body): continue
            if hashlib.sha256(body).hexdigest()!=folder.name or hashlib.md5(body,usedforsecurity=False).hexdigest()!=revision: continue
            if record.get('content_type','').split(';')[0] not in app_allowed_mime(p): continue
            validate_static_bytes(url,body)
            atomic_write(package_path(url),body)
            PACKAGES[url]=dict(record,source=url,revision_recovered_from=base)
            atomic_write(PACKAGE_INDEX,json.dumps(PACKAGES,sort_keys=True,indent=2).encode())
            logger.info('STATIC | ARCHIVED REVISION | %s',url)
            return True
        except (OSError,ValueError,TypeError): continue
    return False


def validate_static_bytes(url, body):
    p=urlsplit(url); suffix=Path(p.path).suffix.lower()
    pin=THX_MEDIA_PINS.get(p._replace(query='').geturl())
    if pin is not None:
        rev,size,sha=pin
        if (len(body)!=size or hashlib.sha256(body).hexdigest()!=sha
                or hashlib.md5(body,usedforsecurity=False).hexdigest()!=rev
                or p.query not in ('','__WB_REVISION__='+rev)):
            raise ValueError('integrity')
    if observed_ui_scope(p.path):
        if not observed_ui_path_allowed(p.path) or not body: raise ValueError('Invalid UI resource')
        prefix=body[:512].lstrip(b'\xef\xbb\xbf \t\r\n').lower()
        if p.path.endswith('/') or suffix=='.html':
            if not re.search(rb'<(?:!doctype\s+html|html\b|head\b)',prefix): raise ValueError('Invalid original UI HTML')
            if observed_ui_scope(p.path)=='/razer-id-splash-screen/':
                # Refuse obvious credential forms and session-bearing markup, even on 200.
                if re.search(rb'<input\b[^>]*(?:type\s*=\s*["\']?password\b|name\s*=\s*["\']?(?:csrf|access[_-]?token|session[_-]?id)\b)|<meta\b[^>]*csrf',body,re.I): raise ValueError('Credential or session HTML not preserved')
        elif prefix.startswith((b'<!doctype html',b'<html',b'<head',b'<body')):
            raise ValueError('HTML instead of UI asset')
        if suffix=='.ico' and (len(body)<6 or body[:4]!=b'\x00\x00\x01\x00' or not int.from_bytes(body[4:6],'little')): raise ValueError('Invalid UI ICO')
        if p.path.endswith('/manifest.json'):
            data=json.loads(body)
            if not isinstance(data,dict) or not data or not any(k in data for k in ('name','short_name','start_url','icons','display','scope','version')): raise ValueError('Invalid original UI manifest')
            if 'icons' in data and (not isinstance(data['icons'],list) or len(data['icons'])>256): raise ValueError('Invalid UI manifest icons')
    if url == OBSERVED_LIGHTING_170:
        data=json.loads(body)
        if (not isinstance(data,dict) or data.get('vendorId')!=5426 or data.get('productId')!=170 or
                not isinstance(data.get('ledConfig'),dict) or not data['ledConfig']):
            raise ValueError('Invalid product 170 lighting manifest')
    if url in OBSERVED_DASHBOARD_769 and suffix=='.png' and (len(body)<33 or body[:8]!=b'\x89PNG\r\n\x1a\n' or body[8:16]!=b'\x00\x00\x00\x0dIHDR' or not int.from_bytes(body[16:20],'big') or not int.from_bytes(body[20:24],'big')):
        raise ValueError('Invalid product 769 PNG header')
    if url == HUNTSMAN_V3_PRO_LIGHTING_MANIFEST:
        data = json.loads(body)
        if (not isinstance(data, dict) or data.get('vendorId') != 5426 or
                data.get('productId') != 678 or data.get('category') != 'KEYBOARD' or
                not isinstance(data.get('ledConfig'), dict) or not data['ledConfig']):
            raise ValueError('Invalid Huntsman V3 Pro lighting manifest')
    if p._replace(query='').geturl() == ALISHA_MAP:
        data=json.loads(body)
        if not isinstance(data,dict) or data.get('version') != 3 or not isinstance(data.get('sources'),list) or not isinstance(data.get('mappings'),str):
            raise ValueError('Invalid Alisha source map')
    if url == THX_VIDEO and (len(body)!=17004261 or body[:4]!=b'\x1aE\xdf\xa3'): raise ValueError('Invalid THX WebM')
    if url in EMPTY_RESOURCE_MANIFESTS:
        # Exact observed original; not a synthesized empty installer response.
        if len(body)!=118 or hashlib.sha256(body).hexdigest()!=EMPTY_RESOURCE_SHA256:
            raise ValueError('Empty resource manifest differs from verified original')
        data=json.loads(body)
        if data.get('resources')!=[] or len(_decode_wire(data['jws']['integrity'].removeprefix('sha256-'),validate=True))!=32:
            raise ValueError('Invalid empty resource manifest declaration')
    if url in {VISUALIZER_ICON, SENSA_ICON} and body[:4]!=b'\x00\x00\x01\x00':
        raise ValueError('Invalid Visualizer ICO signature')
    if url in HAPTIC_HASHES and (body[:4]!=b'PK\x03\x04' or hashlib.sha256(body).hexdigest()!=HAPTIC_HASHES[url]): raise ValueError('Invalid haptic ZIP integrity')
    if suffix=='.gif' and body[:6] not in (b'GIF87a', b'GIF89a'): raise ValueError('Invalid GIF signature')
    if suffix=='.woff' and body[:4]!=b'wOFF': raise ValueError('Invalid WOFF signature')
    if suffix=='.woff2' and body[:4]!=b'wOF2': raise ValueError('Invalid WOFF2 signature')
    if suffix=='.avif':
        box_size=int.from_bytes(body[:4], 'big')
        if len(body)<16 or body[4:8]!=b'ftyp' or not 16<=box_size<=len(body) or box_size%4 or not (body[8:12] in (b'avif',b'avis') or any(body[i:i+4] in (b'avif',b'avis') for i in range(16,box_size,4))):
            raise ValueError('Invalid AVIF file type')
    if suffix=='.wav' and (body[:4]!=b'RIFF' or body[8:12]!=b'WAVE'): raise ValueError('Invalid WAV signature')
    rev=p.query.split('=',1)[1].lower() if p.query.startswith('__WB_REVISION__=') else SHARED_REVISIONS.get(url)
    if url in ORIGIN_REVISION_ALIASES and hashlib.sha256(body).hexdigest()!=ORIGIN_REVISION_ALIASES[url]:
        raise ValueError('HTML revision differs from origin-tested bytes')
    if url in OBSERVED_STATIC_HASHES and hashlib.sha256(body).hexdigest()!=OBSERVED_STATIC_HASHES[url]:
        raise ValueError('Static resource differs from verified original')
    if url not in ORIGIN_REVISION_ALIASES and rev and len(rev)==32 and hashlib.md5(body,usedforsecurity=False).hexdigest()!=rev:
        raise ValueError('Declared asset revision mismatch')
    if url in FILTER_INDEX_URLS:
        if len(body)>FILTER_INDEX_LIMIT: raise ValueError('Excess filtered index size')
        from feedback import unique, bad_constant
        entries=json.loads(body,object_pairs_hook=unique,parse_constant=bad_constant)
        if not isinstance(entries,list) or len(entries)>10000: raise ValueError('Invalid filtered index')
        seen=set()
        for e in entries:
            if not isinstance(e,dict) or set(e)!={'url','revision'}: raise ValueError('Invalid filtered index entry')
            ref=e['url']; rev=e['revision']
            if not isinstance(ref,str) or not re.fullmatch(r'/synapse/assets/(?:js|css|fonts|imgs|videos)/[A-Za-z0-9_./@+ -]{1,500}',ref): raise ValueError('Nonpublic filtered asset')
            if re.search(r'(?i)(?:^|[/._-])(?:auth|oauth|token|session|password|secret|credential|account|login|logout|serial|cookie|api[-_]?key|access[-_]?key|device[-_]?id|user[-_]?id)(?:[/._-]|$)',ref): raise ValueError('Private-shaped filtered asset')
            if not isinstance(rev,str) or not re.fullmatch(r'[a-fA-F0-9]{32}',rev): raise ValueError('Invalid filtered asset revision')
            if not static_base('https://'+APP_HOST+ref) or ref in seen: raise ValueError('Unsafe or duplicate filtered asset')
            seen.add(ref)
    if url==SHARED_INDEX:
        # Validate structure before publication; do not mutate active revisions here.
        entries=json.loads(body)
        if not isinstance(entries,list) or not entries or len(entries)>10000: raise ValueError('Invalid shared index')
        seen={}
        for e in entries:
            if not isinstance(e,dict): raise ValueError('Invalid index entry')
            ref=e.get('url'); r=e.get('revision')
            if not isinstance(ref,str) or not ref.startswith('/synapse/assets/') or not isinstance(r,str) or not re.fullmatch(r'[a-fA-F0-9]{32}',r): raise ValueError('Invalid index entry')
            u='https://'+APP_HOST+ref
            if not static_base(u) or (u in seen and seen[u]!=r.lower()): raise ValueError('Unsafe or conflicting index entry')
            seen[u]=r.lower()


def shared_current(url):
    if not package_valid(url): return False
    try: validate_static_bytes(url,package_path(url).read_bytes()); return True
    except (OSError,ValueError): return False


def preserve_static():
    # Old validated bytes remain available when the original server cannot be reached.
    online={}
    done=set(); skipped=set(); paused=set(); outcomes={}; inspection_errors=set(); confirmed_misses={}; deferred_revisions=[]
    previous_report=read_retry_evidence(ROOT/'static_candidate_report.json')
    old_deferred=previous_report.get('deferred_revisions',[])
    previous_revisions={(row['base'],row['revision']):row for row in old_deferred[:RETRY_EVIDENCE_LIMIT] if isinstance(row,dict) and isinstance(row.get('base'),str) and isinstance(row.get('revision'),str)} if isinstance(old_deferred,list) else {}
    historical_reasons={'historical_unavailable','historical_digest_mismatch','validation_deferred'}
    # The historical shared index declarations are retained as metadata;
    # an original index is loaded from local cache or downloaded below if available.
    # Rebuild dynamic declarations before loading dependent cached records.
    if PACKAGE_INDEX.is_file():
        try:
            previous=json.loads(PACKAGE_INDEX.read_text(encoding='utf-8'))
            PACKAGES.update({k:v for k,v in previous.items() if package_url(k) and isinstance(v,dict)})
            for u in (OPTIONAL_INDEX,HAPTIC_INDEX,*sorted(k for k in previous if optional_metadata(k) and k!=OPTIONAL_INDEX)):
                if package_valid(u): inspect_static(u,package_path(u).read_bytes())
            PACKAGES.update({k:v for k,v in previous.items() if package_url(k) and isinstance(v,dict)})
        except (OSError,ValueError,TypeError): pass
    if package_valid(SHARED_INDEX):
        inspect_static(SHARED_INDEX,package_path(SHARED_INDEX).read_bytes())
    # Historical worker declarations are already available as plain metadata.
    for url in list(PACKAGES):
        if static_managed(url) and not urlsplit(url).query and package_valid(url):
            STATIC_DISCOVERED.add(url)
            if optional_metadata(url) or url==HAPTIC_INDEX or urlsplit(url).path.endswith(('.js','.html','.css','/')) or (observed_ui_scope(urlsplit(url).path) and urlsplit(url).path.endswith('/manifest.json')): inspect_static(url,package_path(url).read_bytes())
    STATIC_DISCOVERED.update(u for u in QUEUE if static_managed(u) and not urlsplit(u).query)
    def priority(url):
        p=urlsplit(url); path=p.path
        # Load the authoritative shared index first, then the exact Profile menu
        # resources before the bulk static inventory. Do not bypass public-CDN checks.
        if url == SHARED_INDEX: return (-4, 0, url)
        if url in PROFILE_MENU_PRIORITY: return (-3, PROFILE_MENU_PRIORITY[url], url)
        if url in PATCH_NOTE_PRIORITY: return (-2, PATCH_NOTE_PRIORITY[url], url)
        if url in GUEST_PRIORITY: return (-2, len(PATCH_NOTE_PRIORITY)+GUEST_PRIORITY[url], url)
        return (-1 if path.endswith(('/sw.js','/service-worker.js')) else 0 if url in STATIC_KNOWN else 1 if '/synapse/assets/js/' in path else 2, 0, url)
    import usage
    while True:
        pending=sorted({PUBLIC_NAVIGATION_ALIASES[u][0] if u in PUBLIC_NAVIGATION_ALIASES and not urlsplit(u).query else u for u in STATIC_DISCOVERED}-done-skipped,key=priority)
        if not pending: break
        held=acquisition_holds(set(pending))
        for url in pending:
            if not usage.device_wanted(url):
                skipped.add(url)
                continue
            done.add(url)
            profile_resource = url in PROFILE_MENU_PRIORITY
            if not static_managed(url):
                if profile_resource: logger.warning('PROFILE MENU | INELIGIBLE | %s', url)
                outcomes[url]='ineligible'
                continue
            p=urlsplit(url); host=p.netloc
            try:
                if host not in online:
                    try: online[host]=public_cdn(host)
                    except OSError: online[host]=False
                valid=shared_current(url)
                downloaded=False
                restored=False
                if profile_resource:
                    logger.info('PROFILE MENU | CHECK | %s | origin_public=%s | local_verified=%s', url, online[host], valid)
                mutable=(url in {SHARED_INDEX, HUNTSMAN_V3_PRO_LIGHTING_MANIFEST} or p.path.endswith(('/','/sw.js','/service-worker.js','/manifest.json','/manifest.js')) or (host!=APP_HOST and url!=THX_VIDEO))
                if not valid and url in held:
                    paused.add(url)
                elif online[host] and usage.wanted(url) and (not valid or (REFRESH_RESOURCES and mutable and url!=HAPTIC_INDEX)):
                    try:
                        fetch_package(url); valid=True; downloaded=True
                    except (OSError,ValueError,http.client.HTTPException,ET.ParseError) as exc:
                        if isinstance(exc,OriginalUnavailable) and not p.query and len(url)<=1024 and len(confirmed_misses)<UPSTREAM_MISS_LIMIT:
                            confirmed_misses[url]={'status':exc.status,'observed':time.time()}
                        logger.info('STATIC | ORIGINAL UNAVAILABLE | %s | %s',url,exc)
                if not valid and url in STATIC_KNOWN and not package_valid(url):
                    if restore_local_static(url):
                        valid=shared_current(url)
                        if valid: restored=True
                if profile_resource:
                    # Recheck the bytes and index after acquisition, not just the HTTP result.
                    valid = shared_current(url)
                    if valid:
                        logger.info('PROFILE MENU | %s | %s | bytes=%d | SHA256=%s', 'DOWNLOADED' if downloaded else 'VERIFIED LOCAL', url, PACKAGES[url]['bytes'], PACKAGES[url]['sha256'])
                    else:
                        logger.warning('PROFILE MENU | MISSING | %s | origin_public=%s | index_present=%s', url, online[host], url in PACKAGES)
                if not valid: outcomes[url]='missing'; continue
                outcomes[url]='downloaded' if downloaded else 'local_history' if restored else 'reused'
                if lighting_manifest_ids(url): capture_package(url)
                if url in (SHARED_INDEX,HAPTIC_INDEX,'https://apps.razer.com/alisha/synapseAssets.json') or optional_metadata(url) or p.path.endswith(('.js','.html','.css','/')) or (observed_ui_scope(p.path) and p.path.endswith('/manifest.json')): inspect_static(url,package_path(url).read_bytes())
            except (OSError,ValueError,http.client.HTTPException) as exc:
                if url in outcomes and outcomes[url] != 'missing':
                    inspection_errors.add(url)
                else:
                    outcomes[url]='missing'
                logger.warning('STATIC | DEFERRED | %s | %s',url,exc)
    # Publish once per pass; only confirmed misses still missing locally.
    # No runtime writes; maintenance always rechecks independently of this record.
    misses={u:r for u,r in confirmed_misses.items() if outcomes.get(u)=='missing'}
    atomic_write(ROOT / UPSTREAM_MISS_FILE,json.dumps(misses,sort_keys=True,separators=(',',':')).encode())
    logger.info('STATIC | UPSTREAM MISS EVIDENCE | confirmed=%d | validity=%ds',len(misses),UPSTREAM_MISS_TTL)
    # Exact revision-qualified originals are only fetched for declared precache entries
    # whose current base bytes cannot be verified as the requested revision.
    for base,revisions in sorted(STATIC_REVISIONS.items()):
        for revision in sorted(revisions):
            url=base+'?__WB_REVISION__='+revision
            if static_revision_lookup(url) or recover_archived_revision(url): continue
            prior=previous_revisions.get((base,revision))
            if prior and (not isinstance(prior.get('reason'),str) or prior['reason'] not in historical_reasons):prior=None
            if prior:
                prior={k:prior[k] for k in ('base','revision','reason','observed','current_base_sha256') if k in prior}
            if not usage.device_wanted(base):
                if prior:deferred_revisions.append(prior)
                continue
            if retry_evidence_current(prior,historical_reasons-{'validation_deferred'}):
                deferred_revisions.append(prior);continue
            if online.get(APP_HOST):
                try: fetch_package(url)
                except (OSError,ValueError,http.client.HTTPException) as exc:
                    # Historical selectors are immutable; a new base response is not their replacement.
                    reason=('historical_unavailable' if isinstance(exc,OriginalUnavailable) else
                            'historical_digest_mismatch' if str(exc) in ('Declared asset revision mismatch','HTML revision differs from origin-tested bytes') else 'validation_deferred')
                    row={'base':base,'revision':revision,'reason':reason,'observed':time.time()}
                    if package_valid(base) and base in PACKAGES:row['current_base_sha256']=PACKAGES[base]['sha256']
                    deferred_revisions.append(row)
                    logger.info('STATIC | %s | %s | %s',reason.replace('_',' ').upper(),url,exc)
            elif prior and prior.get('reason') in historical_reasons:
                deferred_revisions.append(prior)
            else:
                deferred_revisions.append({'base':base,'revision':revision,'reason':'historical_unavailable'})
    worker_inventory={}
    for worker, refs in sorted(WORKER_INVENTORIES.items()):
        available=sum(package_valid(u) for u in refs)
        revision_missing=sum(not static_revision_lookup(u+'?__WB_REVISION__='+r) for u in refs for r in STATIC_REVISIONS.get(u,()))
        worker_inventory[worker]={'available':available,'declared':len(refs),'unresolved_revisions':revision_missing}
    logger.info('STATIC | WORKER INVENTORY | workers=%d | available=%d/%d | unresolved revisions=%d',len(worker_inventory),sum(x['available'] for x in worker_inventory.values()),sum(x['declared'] for x in worker_inventory.values()),sum(x['unresolved_revisions'] for x in worker_inventory.values()))
    logger.info('APP LAUNCHER | CACHE | available=%d/%d | revisions=%d/%d | scopes=%d | scoped verified=%d/%d', sum(package_valid(u) for u in BUNDLED_LAUNCHER_BASES), len(BUNDLED_LAUNCHER_BASES), sum(bool(static_revision_lookup(u)) for u in BUNDLED_LAUNCHER_REVISIONS), len(BUNDLED_LAUNCHER_REVISIONS), len(BUNDLED_LAUNCHER_SCOPES), sum(package_valid(u) for u in APP_LAUNCHER_RESOURCES), len(APP_LAUNCHER_RESOURCES))
    logger.info('STATIC | SHARED INDEX | verified=%d | declared=%d',sum(shared_current(u) for u in SHARED_REVISIONS),len(SHARED_REVISIONS))
    scoped_ok = sum(shared_current(u) for u in PROFILE_MENU_SCOPED)
    shared_ok = sum(shared_current(u) for u in PROFILE_MENU_SHARED)
    entry_ok = shared_current(PROFILE_MENU_ENTRY)
    index_ok = shared_current(PROFILE_MENU_ENTRY + 'index.html')
    aliases_equal = (PACKAGES[PROFILE_MENU_ENTRY]['sha256'] == PACKAGES[PROFILE_MENU_ENTRY + 'index.html']['sha256']) if entry_ok and index_ok else None
    logger.info('PROFILE MENU | SUMMARY | entry_verified=%s | index_verified=%s | entry_index_same_sha256=%s | scoped_verified=%d/%d | shared_verified=%d/%d | known_resources_ready=%s | rendering_not_tested', entry_ok, index_ok, aliases_equal, scoped_ok, len(PROFILE_MENU_SCOPED), shared_ok, len(PROFILE_MENU_SHARED), scoped_ok == len(PROFILE_MENU_SCOPED) and shared_ok == len(PROFILE_MENU_SHARED))
    logger.info('RELEASE PATCH NOTE | SUMMARY | scoped_verified=%d/%d | shared_verified=%d/%d | rendering_not_tested', sum(shared_current(u) for u in PATCH_NOTE_SCOPED), len(PATCH_NOTE_SCOPED), sum(shared_current(u) for u in PATCH_NOTE_SHARED), len(PATCH_NOTE_SHARED))
    logger.info('GUEST | SUMMARY | scoped_verified=%d/%d | shared_verified=%d/%d | rendering_not_tested', sum(shared_current(u) for u in GUEST_SCOPED), len(GUEST_SCOPED), sum(shared_current(u) for u in GUEST_SHARED), len(GUEST_SHARED))
    declared_filters=report_asset_index_sources()
    preserve_declared_asset_filters(declared_filters,online.get(APP_HOST,False))
    for url in sorted(OBSERVED_DEVICE_RESOURCES & outcomes.keys()):
        logger.info('DEVICE RESOURCE | %s | %s',outcomes[url].upper(),url)
    for url in sorted(OBSERVED_UI_RESOURCES & outcomes.keys()):
        logger.info('UI RESOURCE | %s | %s',outcomes[url].upper(),url)
    for scope in OBSERVED_UI_ROOTS:
        scoped={u:v for u,v in outcomes.items() if urlsplit(u).path.startswith(scope)}
        if scoped:
            logger.info('UI RESOURCE | SUMMARY | scope=%s | available=%d/%d | rendering not tested',scope,sum(v in ('downloaded','reused','local_history') for v in scoped.values()),len(scoped))
    engine170='https://apps.razer.com/synapse/lighting-engine/manifest/DeviceManifest_170_0.json' 
    if OBSERVED_LIGHTING_170 in outcomes:
        if shared_current(OBSERVED_LIGHTING_170) and shared_current(engine170):
            logger.info('DEVICE RESOURCE | product 170 lighting manifests | exact SHA256 match=%s | independent URLs retained',PACKAGES[OBSERVED_LIGHTING_170]['sha256']==PACKAGES[engine170]['sha256'])
        else: logger.info('DEVICE RESOURCE | product 170 lighting manifests | comparison unavailable; no alias')
    counts={k:sum(v==k for v in outcomes.values()) for k in ('downloaded','reused','local_history','missing','ineligible')}
    if set(outcomes)!=done or sum(counts.values())!=len(done):
        raise RuntimeError('Static candidate accounting mismatch')
    logger.info('STATIC | Device resources outside scope=%d | recovery holds=%d',len(skipped),len(paused))
    report={'candidates':len(done),'outside_scope':len(skipped),'recovery_holds':len(paused),'counts':counts,'outcomes':outcomes,'inspection_errors':sorted(inspection_errors),'declared_revisions':sum(map(len,STATIC_REVISIONS.values())), 'deferred_revisions':deferred_revisions, 'worker_inventory':worker_inventory}
    atomic_write(ROOT / 'static_candidate_report.json', json.dumps(report,indent=2,sort_keys=True).encode())
    logger.info('STATIC | SUMMARY | candidates=%d | declared revisions=%d | %s | inspection_errors=%d',len(done),report['declared_revisions'],counts,len(inspection_errors))


def user_discovery_url(url):
    if private_device_url(url): return None
    # Separate public-service discovery candidates from installation manifests.
    try:
        p = urlsplit(url)
        return (p.scheme == 'https' and p.netloc == 'discovery.razerapi.com'
                and p.path == '/user/endpoints' and not p.fragment
                and (not p.query or re.fullmatch(r'product=[A-Za-z0-9_-]{1,64}', p.query)))
    except ValueError:
        return False


def api_url(url):
    if private_device_url(url): return None
    if release_notes_url(url):
        return urlsplit(url)
    # Public distribution endpoints only; no auth, arbitrary query keys or redirects.
    try:
        if len(url) > 8192 or any(ord(c) < 33 or ord(c) > 126 for c in url):
            return None
        p = urlsplit(url)
        if p.scheme != 'https' or p.netloc not in API_HOSTS or p.fragment:
            return None
        if p.netloc.startswith('discovery'):
            return p if (url in PUBLIC_SERVICE_DISCOVERY or (p.path == '/api/v1/endpoints' and not p.query)) else None
        if not re.fullmatch(r'/api/v1/releases/[A-Za-z0-9_-]{1,128}/tags/prod/products', p.path):
            return None
        q = parse_qs(p.query, keep_blank_values=True, strict_parsing=True, max_num_fields=7)
        if set(q) - API_FIELDS or not {'os','osver','arch','l'} <= set(q):
            return None
        if any(len(v) != 1 or len(v[0]) > 512 or any(ord(c) < 32 or ord(c) == 127 for c in v[0]) for v in q.values()):
            return None
        return p
    except ValueError:
        return None


def api_path(url):
    p = api_url(url)
    if p is None:
        raise ValueError('Unsupported API URL')
    root = RESOURCE_ROOT.resolve()
    path = (root / p.netloc / (hashlib.sha256(url.encode('utf-8')).hexdigest() + '.json')).resolve()
    if not path.is_relative_to(root):
        raise OSError('Unsafe API path')
    return path


def validate_api(url, body):
    if not 0 < len(body) <= MAX_API:
        raise ValueError('Invalid API response size')
    obj = json.loads(body)
    if release_notes_url(url):
        if not isinstance(obj, dict) or set(obj) != {'title', 'firstPost'} or not all(isinstance(obj[k], str) and obj[k].strip() for k in ('title', 'firstPost')):
            raise ValueError('Invalid public Release Notes JSON')
        return body
    if url in PUBLIC_SERVICE_DISCOVERY:
        endpoints = obj.get('endpoints') if isinstance(obj, dict) else None
        if not isinstance(endpoints, list) or not 0 < len(endpoints) <= 256 or not all(isinstance(x, dict) and set(x) == {'name', 'hash'} and isinstance(x['name'], str) and isinstance(x['hash'], str) for x in endpoints):
            raise ValueError('Invalid public service discovery response')
        return body
    data = obj.get('data') if isinstance(obj, dict) else None
    items = data.get('items') if isinstance(data, dict) else None
    if not isinstance(items, list) or not items:
        raise ValueError('Missing or empty API data.items')
    if urlsplit(url).netloc.startswith('discovery'):
        if not all(isinstance(x, dict) and isinstance(x.get('name'), str) and isinstance(x.get('hash'), str) for x in items):
            raise ValueError('Invalid discovery items')
    else:
        if not all(isinstance(x, dict) and isinstance(x.get('name'), str) and isinstance(x.get('modules'), list) for x in items):
            raise ValueError('Invalid manifest items')
    return body


def exact_api(url):
    record = API_RECORDS.get(url)
    if not isinstance(record, dict):
        return None
    try:
        path = api_path(url)
        if not path.is_file() or not 0 < path.stat().st_size <= MAX_API or path.stat().st_size != record.get('bytes'):
            return None
        body = path.read_bytes()
        if hashlib.sha256(body).hexdigest() != record.get('sha256'):
            return None
        return validate_api(url, body), 'preserved exact API JSON'
    except (OSError, ValueError):
        return None


def fetch_api(url):
    if release_notes_url(url) and url not in RELEASE_NOTES_URLS:
        raise ValueError('Release Notes URL not independently declared')
    p = api_url(url)
    if p is None:
        raise ValueError('Unsupported API URL')
    addresses = {ipaddress.ip_address(a[4][0]) for a in resolvers.getaddrinfo(p.netloc, 443, type=socket.SOCK_STREAM)}
    if not addresses or not all(a.is_global for a in addresses):
        raise OSError('API redirected or not public')
    conn = http.client.HTTPSConnection(p.netloc, timeout=30, context=ssl.create_default_context())
    resolvers.pin(conn)
    try:
        conn.connect()
        if not ipaddress.ip_address(conn.sock.getpeername()[0]).is_global:
            raise OSError('Nonpublic API peer')
        conn.request('GET', p.path + ('?' + p.query if p.query else ''), headers={'Accept':'application/json', 'Accept-Encoding':'identity', 'User-Agent':USER_AGENT})
        r = farm_maintenance.upstream_response(conn)
        if r.status != 200 or r.getheader('Content-Encoding','identity').lower() != 'identity' or r.getheader('Set-Cookie'):
            raise OSError(f'Unexpected or nonpublic original API response HTTP {r.status}')
        size = r.getheader('Content-Length')
        if size is not None and not 0 < int(size) <= MAX_API:
            raise ValueError('Invalid API Content-Length')
        body = data_farm.downloaded(r.read(MAX_API + 1),'updates','public_api')
        if size is not None and len(body) != int(size):
            raise OSError('Incomplete API response')
        validate_api(url, body)
        metadata = {}
        if release_notes_url(url):
            mime = r.getheader('Content-Type', '')
            if not re.fullmatch(r'application/json(?:\s*;\s*charset=utf-8)?', mime, re.I):
                raise ValueError('Unexpected Release Notes Content-Type')
            metadata['content_type'] = mime
            etag = r.getheader('ETag', '')
            if re.fullmatch(r'(?:W/)?"[\x21\x23-\x7e]{1,512}"', etag):
                metadata['etag'] = etag
        atomic_write(api_path(url), body)
        digest = hashlib.sha256(body).hexdigest()
        API_RECORDS[url] = {'bytes':len(body), 'sha256':digest, 'source':url, **metadata}
        atomic_write(API_INDEX, json.dumps(API_RECORDS, indent=2, sort_keys=True).encode())
        logger.info('API | DOWNLOADED | %s | %d bytes | SHA256=%s', url, len(body), digest)
    finally:
        conn.close()


def preserve_apis(bootstrap_only=False):
    if not bootstrap_only:
        register_current_release_notes_version()
    if API_INDEX.is_file():
        try:
            old = json.loads(API_INDEX.read_text(encoding='utf-8'))
            if isinstance(old, dict):
                API_RECORDS.update({k:v for k,v in old.items() if api_url(k)})
        except (OSError, ValueError) as exc:
            logger.warning('API | index unreadable | %s', exc)
    urls = set(API_BOOTSTRAP_URLS) | PUBLIC_SERVICE_DISCOVERY
    if not bootstrap_only:
        urls.update(RELEASE_NOTES_URLS)
        urls.update(u for u in RECOVERY_QUEUE if api_url(u) and (not release_notes_url(u) or u in RELEASE_NOTES_URLS))
    pending = {u for u in RECOVERY_QUEUE if user_discovery_url(u) and u not in PUBLIC_SERVICE_DISCOVERY}
    for url in sorted(pending):
        logger.info('SERVICE-DISCOVERY | recovery deferred pending original response validation | %s', url)
    counts = dict(downloaded=0, reused=0, embedded=0, missing=0)
    online = {}
    for url in sorted(urls):
        try:
            if exact_api(url) is not None and not (release_notes_url(url) and REFRESH_RESOURCES):
                counts['reused'] += 1
                logger.info('API | REUSED | %s', url)
                continue
            host = urlsplit(url).netloc
            if host not in online:
                try:
                    addresses = {ipaddress.ip_address(a[4][0]) for a in resolvers.getaddrinfo(host, 443, type=socket.SOCK_STREAM)}
                    online[host] = bool(addresses) and all(a.is_global for a in addresses)
                except (OSError, ValueError):
                    online[host] = False
            if not online[host]:
                raise OSError('API redirected or unavailable')
            fetch_api(url)
            counts['downloaded'] += 1
        except (OSError, ValueError, http.client.HTTPException) as exc:
            if release_notes_url(url) and exact_api(url) is not None:
                counts['reused'] += 1
                logger.info('API | REFRESH DEFERRED | %s | verified original retained | %s', url, exc)
            else:
                counts['missing'] += 1
                logger.info('API | DEFERRED | %s | %s', url, exc)
    logger.info('API | SUMMARY | captured=%d | %s', len(urls), ' | '.join(f'{k}={v}' for k,v in counts.items()))


def initialize_catalog():
    preserve_apis(bootstrap_only=True)
    originals=[exact_api(url) for url in PRODUCT_CATALOG_URLS]
    bodies=[item[0] for item in originals if item is not None]
    if not bodies:
        logger.warning('CATALOG | original unavailable; retained historical URL metadata only')
        return
    try:
        visuals = {}
        sizes = {}
        installers = set()
        for body in bodies:
            for key,value in visual_inventory(body).items():
                if key in visuals and visuals[key]!=value:raise ValueError('Conflicting visual declaration')
                visuals[key]=value
        for app in (app for body in bodies for app in json.loads(body)['data']['items']):
            for module in app['modules']:
                url = module['download_url']
                size = int(module['file_size'])
                if not package_url(url) or not 0 < size <= 8*1024**3:
                    continue
                if url in sizes and sizes[url] != size:
                    raise ValueError('Conflicting catalog sizes')
                sizes[url] = size
                if app['name'] in {'Alisha','Sophie','SophieLite','Natalie'}:
                    installers.add(url)
        VISUALS.update(visuals)
        for url, size in sizes.items():
            if url not in MODULES:
                EXPECTED[url] = size
        register_primary_installers(sizes, "Manifest declared")
        ADDITIONAL_INSTALLERS.update(installers)
        KNOWN_ADDITIONAL.update(installers)
        logger.info('CATALOG | original API | visuals=%d | packages=%d', len(visuals),len(sizes))
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        logger.warning('CATALOG | declaration parsing deferred | %s', type(exc).__name__)


from historical_sources import register
register(globals())
