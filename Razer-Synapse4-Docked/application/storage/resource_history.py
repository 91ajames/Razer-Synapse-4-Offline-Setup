"""Additive coverage and optional SHA-256-pinned local historical recovery."""
import hashlib
import json
from urllib.parse import urlsplit
from collections import Counter
import acquisition as a
from operation import reserve

# Snapshot the original declaration set before runtime discovery changes it.
ORIGINAL_EXPECTED = dict(a.EXPECTED)


def register_expected():
    for url in sorted(a.EXPECTED):
        if a.installation_url(url):
            a.capture_package(url, 'Manifest declared' if url in a.MODULES else None)


def report_coverage():
    rows = []
    for url, size in sorted(a.EXPECTED.items()):
        route = ('ineligible' if not a.package_url(url) else 'manifest' if a.managed_manifest(url)
                 else 'static' if a.static_managed(url) else 'special' if url == 'https://apps.razer.com/chroma-app/dashboard/manifests' else 'package')
        try:
            status = 'verified' if a.package_valid(url) else 'ineligible' if route == 'ineligible' else 'not_verified'
        except (OSError, ValueError):
            status = 'inspection_error'
        rows.append(dict(url=url, expected_bytes=size, original=url in ORIGINAL_EXPECTED,
                         original_expected_bytes=ORIGINAL_EXPECTED.get(url),
                         original_size_match=(a.PACKAGES.get(url, {}).get('bytes') == ORIGINAL_EXPECTED[url]) if url in ORIGINAL_EXPECTED and status == 'verified' else None,
                         route=route, status=status))
    counts = dict(Counter(r['status'] for r in rows))
    original_counts = dict(Counter(r['status'] for r in rows if r['original']))
    report = dict(counts=counts, original_counts=original_counts, declarations=rows)
    a.atomic_write(a.ROOT/'expected_package_coverage.json', json.dumps(report, indent=2, sort_keys=True).encode())
    a.logger.info('COVERAGE | EXPECTED | %s | original=%s', counts, original_counts)


def import_local_history():
    """Opt-in flat inbox: <SHA256>.resource. Only source-pinned static originals.

    No untrusted metadata, ZIP extraction, guessed URL or active-file replacement.
    Known historical static bodies may be archived even when a newer base exists.
    Exact historical revision activation is left to existing recover_archived_revision.
    """
    inbox = a.ROOT/'Historical_Inbox'
    if not inbox.exists():
        return
    if inbox.is_symlink() or not inbox.is_dir():
        raise ValueError('Unsafe historical inbox')
    counts = Counter()
    for url, (digest, size, headers) in sorted(a.STATIC_KNOWN.items()):
        source = inbox/(digest+'.resource')
        if not source.exists() and not source.is_symlink():
            continue
        try:
            if source.is_symlink() or not source.is_file() or not a.package_url(url) or not a.static_managed(url) or a.managed_manifest(url):
                raise ValueError('Ineligible local historical resource')
            if not 0 < size <= a.resource_limit(url) or source.stat().st_size != size:
                raise ValueError('Historical size mismatch')
            body = source.read_bytes()
            if len(body) != size or hashlib.sha256(body).hexdigest() != digest:
                raise ValueError('Historical SHA256 mismatch')
            p = urlsplit(url)
            if headers.get('Content-Type','').split(';')[0] not in a.app_allowed_mime(p):
                raise ValueError('Historical MIME mismatch')
            a.validate_vendor_digest(url, digest, headers)
            a.validate_static_bytes(url, body)
            record = a.metadata_record(url, dict(source=url, bytes=size, sha256=digest, local_history=True), headers)
            dest = a.STATIC_ARCHIVE/hashlib.sha256(url.encode()).hexdigest()/digest
            payload, meta = dest/'original.resource', dest/'metadata.json'
            # Do not follow links or replace existing archive contents.
            if not dest.resolve().is_relative_to(a.RESOURCE_ROOT.resolve()) or any(x.is_symlink() for x in (a.STATIC_ARCHIVE,dest.parent,dest,payload,meta)):
                raise ValueError('Unsafe archive path')
            if payload.exists() and (not payload.is_file() or a.file_digest(payload)!=digest):
                raise ValueError('Existing archive conflict')
            if meta.exists():
                old = json.loads(meta.read_text())
                if any(old.get(k)!=record[k] for k in ('source','bytes','sha256')):
                    raise ValueError('Existing archive metadata conflict')
            if payload.exists() and meta.exists():
                counts['reused'] += 1
            else:
                reserve(a.ROOT, size + 4*1024**2)
                if not payload.exists(): a.atomic_write(payload, body)
                if not meta.exists(): a.atomic_write(meta, json.dumps(record, indent=2, sort_keys=True).encode())
                counts['archived'] += 1
            # No active promotion here; existing static recovery handles it.
            a.logger.info('HISTORY | VERIFIED | %s | SHA256=%s', url, digest)
        except (OSError, ValueError, TypeError, AttributeError) as exc:
            counts['rejected'] += 1
            a.logger.warning('HISTORY | REJECTED | %s | %s', url, exc)
    a.logger.info('HISTORY | SUMMARY | %s', dict(counts))
