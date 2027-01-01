"""Native console formatting and current diagnostic decoding (read-only)."""
import argparse, json, re, sys
from retry_state import LIMIT as RECOVERY_FAILURE_LIMIT
from datetime import datetime, timezone

DIAGNOSTIC_PREFIX = 'DIAGNOSTICS '
ERROR_PREFIX = 'LOGGING '

# Structured schema 1 framing.
DIAGNOSTIC_MARKER = ' | DIAGNOSTIC | '
FIELD_NAMES = {
    'public_path':'path', 'category':'result', 'declared_content_length':'length',
    'body_bytes_written':'bytes', 'body_write_complete':'complete',
    'elapsed_ms':'ms', 'additional_responses':'extra_responses',
    'alias_declaration':'alias', 'credential_headers':'credential_flags',
    'query_present':'query', 'local_device_request':'local_device',
    'local_cookie_ignored':'local_cookie_ignored', 'unresolved_group':'group',
    'public_catalog_count':'public_catalog', 'preflight_policy_match':'preflight_match',
}
REVERSE_NAMES = {v:k for k,v in FIELD_NAMES.items()}
UTC_RECORD = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?\+00:00')
SAFE_WORD = re.compile(r'[A-Za-z_/.][A-Za-z0-9_./:@+%~-]*')
FIELD_KEY = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')
PRIVACY_REASONS = {'account_credentials','account_identifier','device_identifier','invalid_target','post_disabled','diagnostic_host_blocked'}


# Configured purposes and Windows log references, not live path evidence.
EC_SERVICE_LOG_HOST = 'ec.razer.com'
EC_SERVICE_LOG_PATH = '/7/servicelog/put'
EC_SERVICE_LOG_ENDPOINT = 'https://'+EC_SERVICE_LOG_HOST+EC_SERVICE_LOG_PATH
KINESIS_DIAGNOSTIC_HOST = 'kinesis-debug-api.razerapi.com'
INSTALLER_GATEWAY_HOST = 'u05srooyhc.execute-api.us-east-1.amazonaws.com'
AWS_KINESIS_HOST = 'kinesis.us-east-1.amazonaws.com'
AWS_KINESIS_REGIONS = frozenset((
    'us-east-1','us-east-2','us-west-1','us-west-2',
    'eu-central-1','eu-west-1','eu-west-2','eu-west-3',
    'eu-south-1','eu-south-2','eu-north-1','eu-central-2',
))
AWS_KINESIS_HOSTS = frozenset(f'kinesis.{region}.amazonaws.com' for region in AWS_KINESIS_REGIONS)
KINESIS_BLOCK_LABEL = 'Kinesis telemetry-related request blocked locally'
TELEMETRY_PURPOSES = {
    EC_SERVICE_LOG_HOST: 'Account-linked service activity reporting',
    KINESIS_DIAGNOSTIC_HOST: 'Application usage telemetry',
    INSTALLER_GATEWAY_HOST: 'Installer telemetry credential retrieval',
    **{host:'AWS Kinesis data streaming' for host in sorted(AWS_KINESIS_HOSTS)},
}
# Additional exact names that terminate locally and return HTTP 403.
OFFLINE_HOSTS = frozenset("""
alexa-927410827.us-east-1.elb.amazonaws.com
app-assets.razer.com.ow23c.com
appcasts.razer.com
appsbeta.razer.com
axon-assets-cdn.razerzone.com.gccdn.cn
b6y6lf1s29.execute-api.us-east-1.amazonaws.com
bespoke-analytics.razerapi.com
dl.razerzone.com.gccdn.cn
e29596.b.akamaiedge.net
fs.razersynapse.com
gors.razerapi.com
maxineapi.razersynapse.com
o72136.ingest.sentry.io
o72136.ingest.us.sentry.io
pubsub-api.razerapi.com
pubsub.razersynapse.com
rcd-prod-axon-api-2117876768.us-east-1.elb.amazonaws.com
""".split())
GUIDE_HOST = 'dl.razerzone.com'
SHORT_DOWNLOAD_HOST = 'dl.razer.com'
DOWNLOAD_HOSTS = frozenset((GUIDE_HOST, SHORT_DOWNLOAD_HOST))
# Keep the original catalog paths for historical activity and signed-in portal bookmarks.
PUBLIC_GUIDES = frozenset({
    '/master-guides/Abyssus/Abyssus3500OMG-RUS.pdf',
    '/master-guides/Abyssus/Abyssus1800OMG-ENG.pdf',
    '/master-guides/RazerSynapse/Abyssus2000-00000094-en.pdf',
    '/master-guides/RazerSynapse/AbyssusV2-00000091-en.pdf',
    '/master-guides/Abyssus2014/Abyssus2014OMG-ENG.pdf',
})
LOCAL_PURPOSES = {**TELEMETRY_PURPOSES, **dict.fromkeys(sorted(OFFLINE_HOSTS), 'Unconfirmed service')}
# Earlier local records remain readable. Only OFFLINE_HOSTS can receive new local denials.
LOCAL_PURPOSES.update(dict.fromkeys(sorted(DOWNLOAD_HOSTS), 'Local guides and public downloads'))
TELEMETRY_LABELS = {host:purpose+' blocked locally' for host,purpose in LOCAL_PURPOSES.items()}
TELEMETRY_LABELS.update(dict.fromkeys(DOWNLOAD_HOSTS, 'Request blocked locally'))
INSTALLER_LOG_REFERENCE = r'Reference: C:\ProgramData\Razer\Installer2\lwi2_*.log'
TELEMETRY_LOG_REFERENCES = {
    **dict.fromkeys(sorted(OFFLINE_HOSTS), 'Local response only'),
    **dict.fromkeys(DOWNLOAD_HOSTS, 'Earlier local guide activity'),
    EC_SERVICE_LOG_HOST: 'Reference: Razer Central Service.log',
    KINESIS_DIAGNOSTIC_HOST: 'Reference: background-manager.log and cef_w11.log',
    INSTALLER_GATEWAY_HOST: INSTALLER_LOG_REFERENCE,
    **{host:INSTALLER_LOG_REFERENCE for host in sorted(AWS_KINESIS_HOSTS)},
}
# AWS documents these exact operation selectors; never echo an arbitrary header.
AWS_KINESIS_OPERATIONS = {f'Kinesis_20131202.{name}':name for name in ('PutRecord','PutRecords')}

# Keep the same vocabulary for the request, repeated events, log rendering and
# backup import. An arbitrary string, even a short one, could be an identifier.
_ROUTE_WORDS = frozenset("""
api app apps application applications service services check health healthz status ping
prod production public latest version versions appcast appcasts feed feeds update updates
razer synapse synapse4 axon windows win32 stable release releases channel channels
config configuration settings flags features bootstrap data files downloads assets
resources resource catalog content metadata manifest manifests modules devices products
discovery endpoints events event collect batch analytics metrics track push notifications
pubsub messages socket socket.io ws websocket connect subscribe publish store envelope
""".split())
_ROUTE_FILE = re.compile(r'(?:index\.html|favicon\.ico|robots\.txt|service-worker\.js|(?:appcasts?|feeds?|updates?|version|config|settings|manifest|metadata|catalog|resources?|products|latest|releases?|status)\.(?:xml|json|txt|rss))')


def public_service_path(path):
    """Recognize only complete public route shapes, never a guessed prefix."""
    if not isinstance(path,str) or not path.startswith('/') or '//' in path or len(path)>192:
        return False
    parts=path[1:].removesuffix('/').split('/')
    if len(parts)>8:
        return False
    if not path.endswith('/') and _ROUTE_FILE.fullmatch(parts[-1]):
        parts.pop()
    return all(part in _ROUTE_WORDS or re.fullmatch(r'v[0-9]{1,2}(?:\.[0-9]{1,2})?',part) for part in parts)


def _catalog_guide(path):
    """Match an entire published guide path, never a prefix or a caller-supplied filename."""
    if (not isinstance(path, str) or len(path)>192 or
            not re.fullmatch(r'/master-guides/[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+[.]pdf',path)):
        return False
    from tools.device_details import DETAILS
    url = 'https://dl.razerzone.com'+path
    return any(row.get('Guide') == url for row in DETAILS.values())


def diagnostic_endpoint(host,path):
    if host in LOCAL_PURPOSES and (path=='/' or (host==EC_SERVICE_LOG_HOST and path==EC_SERVICE_LOG_PATH)):
        return path
    if host in {'dl.razerzone.com','dl.razerzone.com.gccdn.cn'} and _catalog_guide(path):
        return path
    if (host in OFFLINE_HOSTS or host in DOWNLOAD_HOSTS) and public_service_path(path):
        return path
    return None


TLS_LABELS = {
    'tls_peer_eof': 'Peer disconnected during handshake',
    'tls_peer_unknown_ca': 'Peer rejected certificate authority',
    'tls_peer_bad_certificate': 'Peer rejected certificate',
    'tls_peer_handshake_alert': 'Peer sent TLS handshake failure alert',
    'diagnostic_host_tls_accepted': 'Local TLS handshake completed',
    'tls_sni_or_callback': 'SNI or TLS callback rejected',
    'tls_plain_http': 'Plain HTTP received on TLS listener',
    'tls_protocol_mismatch': 'TLS protocol mismatch',
    'tls_handshake_failed': 'Handshake failed',
}


def diagnostic_class(row):
    event, category = row.get('event'), row.get('category')
    if event == 'http':
        status = row.get('status')
        level = ('WARNING' if status==503 and category=='recovery_pending' else
                 'ERROR' if type(status) is int and status >= 500 else
                 'WARNING' if status is None or row.get('body_write_complete') is False else
                 'INFO' if status == 403 and category in PRIVACY_REASONS else
                 'WARNING' if type(status) is int and status >= 400 else 'INFO')
        component = str(row.get('transport','http')).upper()
        if component not in ('HTTP','HTTPS'): component = 'HTTP'
        return component, level
    if event == 'connection':
        return ('TLS' if category in TLS_LABELS else 'CONNECTION'), 'INFO' if category in ('tls_peer_eof','diagnostic_host_tls_accepted') else 'ERROR' if category == 'handler_error' else 'WARNING'
    return 'DIAGNOSTICS', 'ERROR' if event == 'diagnostic_error' else 'INFO'


def window_time(seconds):
    hours, remainder = divmod(seconds,3600)
    minutes, seconds = divmod(remainder,60)
    return ' '.join(str(n)+unit for n,unit in ((hours,'h'),(minutes,'m'),(seconds,'s')) if n) or '0s'


def repeat_text(row, blocked=False):
    n=row.get('repeat_count')
    if type(n) is not int or n<=0:return ''
    label='Additional Block Request' if blocked else 'Additional Occurrences'
    result=f" | {label}={n}"
    if 'total_ao' in row:
        total=row.get('total_ao')
        result+=' | Total AO='+(str(total) if type(total) is int and total>=n else 'unavailable')
    window=row.get('window_seconds')
    if type(window) is int and window>=0:
        result+=' | window='+window_time(window)
    if 'total_window_seconds' in row:
        seconds=row.get('total_window_seconds')
        result+=' | Total W='+(window_time(seconds) if type(seconds) is int and seconds>=0 else 'unavailable')
    return result


def console_diagnostic(row, fallback=None, include_group=False):
    event=row.get('event'); component,level=diagnostic_class(row)
    category=row.get('category')
    if event=='http':
        status=row.get('status');host=row.get('host');path=row.get('public_path')
        labels={'account_identifier':'account identifier protected','account_credentials':'account credentials protected',
                'account_access':'account access protected','device_identifier':'device information protected',
                'telemetry_route':'telemetry route protected','invalid_target':'invalid target protected',
                'private_resource':'private resource protected','possible_identifier':'possible identifier protected','path_not_available':'path unavailable',
                'unclassified_api_route':'unclassified API route','unclassified_route':'unclassified route',
                'host_rejected':'host rejected','host_sni_mismatch':'host/SNI mismatch'}
        target=(host or '[unknown host]')+(path or (row.get('public_route_scope') or '/')+'['+labels.get(row.get('path_protection'),'path unavailable')+']')
        telemetry_no_response=(status is None and host in LOCAL_PURPOSES and
                               category in ('diagnostic_host_blocked','no_http_response'))
        telemetry_block=category=='diagnostic_host_blocked' and host in LOCAL_PURPOSES and not telemetry_no_response
        endpoint=None
        if telemetry_block and status==403 and not path:
            endpoint=diagnostic_endpoint(host,row.get('diagnostic_endpoint_observed'))
            if endpoint is None and row.get('diagnostic_root_observed') is True:endpoint='/'
        if telemetry_no_response:
            target=host
        elif telemetry_block:
            target=host+(endpoint or ('/[path protected]' if host in OFFLINE_HOSTS else '/[telemetry route protected]'))
        else:
            query=row.get('public_release_query') or row.get('public_navigation_query')
            if query: target+='?'+query
            if row.get('public_route_file') and not path: target+=' | public filename '+row['public_route_file']
            if row.get('resolved_source'): target+=' | resolved source'
        text=f"{row.get('method','OTHER')} {status if status is not None else 'NO RESPONSE'} | {target}"
        if category=='online_guide':
            text+=' | Online'
        if telemetry_no_response:
            if row.get('method','OTHER')=='OTHER':
                text='NO HTTP RESPONSE | '+target+' | Request method and path unavailable; no upstream forwarding'
            else:
                text+=' | Request path not confirmed; no upstream forwarding'
            text+=' | '+TELEMETRY_LOG_REFERENCES[host]
        elif telemetry_block:
            text+=' | '+TELEMETRY_LABELS[host]
            if endpoint:
                text+=' | observed endpoint='+('https://' if component=='HTTPS' else 'http://')+host+endpoint
            elif host==EC_SERVICE_LOG_HOST:
                text+=' | known endpoint='+EC_SERVICE_LOG_ENDPOINT+' (Windows log evidence; live HTTP path not observed)'
            if (host in AWS_KINESIS_HOSTS and endpoint=='/' and row.get('method')=='POST'
                    and row.get('diagnostic_operation') in AWS_KINESIS_OPERATIONS.values()):
                text+=' | operation='+row['diagnostic_operation']
            if type(row.get('repeat_count')) is int and row['repeat_count']>0:
                text+=repeat_text(row,blocked=True)
            else:
                text+=' | '+TELEMETRY_LOG_REFERENCES[host]
        elif category not in ('served','online_guide'): text+=' | '+words(category)
        if row.get('legacy_manifest_post') is True: text+=' | legacy manifest POST blocked locally'
        if category in ('feedback_saved_locally','feedback_no_archive_password') and type(row.get('feedback_attachment')) is bool:
            text+=' | diagnostic ZIP included' if row['feedback_attachment'] else ' | no diagnostic ZIP'
        if status==403 and row.get('method')=='POST' and host=='apps.razer.com' and path=='/api/feedback/report/submit':
            text+=' | feedback blocked locally'
        if row.get('index_request_shape') or row.get('miss_query_shape'): text+=' | '+words(row.get('index_request_shape') or row['miss_query_shape'])
        if row.get('index_query_details'): text+=' | '+row['index_query_details']
        if row.get('navigation_query_shape'): text+=' | '+words(row['navigation_query_shape'])
        if row.get('protected_query'): text+=' | '+labels.get(row['protected_query'],'query protected')
        if row.get('audit_query_keys'):text+=' | query keys='+row['audit_query_keys']+' | other keys='+str(row.get('audit_other_keys',0))
        if row.get('release_payload_shared'):text+=' | shared acquired release payload'
        if row.get('local_representation'):text+=' | representation='+row['local_representation']
        text+=f" | {row.get('body_bytes_written',0)} bytes"
        if row.get('body_write_complete') is False:
            text+=' | transfer incomplete'
            if row.get('transfer_failure') in {'peer_disconnected','source_short_read','response_io_failure','connection_interrupted','byte_count_mismatch'}:
                text+=' | '+words(row['transfer_failure'])
            if type(row.get('expected_body_bytes')) is int: text+=f" | expected {row['expected_body_bytes']} bytes"

        elif row.get('body_write_complete') is None: text+=' | transfer unconfirmed'
        if row.get('elapsed_ms') is not None: text+=f" | {row['elapsed_ms']}ms"
        if include_group and row.get('unresolved_group'): text+=f" | group={row['unresolved_group']}"
    elif event=='connection':
        text=TLS_LABELS.get(category,words(category))
        if row.get('host'): text+=' | '+row['host']
        if category=='tls_sni_or_callback' and row.get('host')==EC_SERVICE_LOG_HOST:
            text+=' | account-linked service-log reporting blocked locally'
            text+=' | known endpoint='+EC_SERVICE_LOG_ENDPOINT+' (Windows log evidence; live HTTP path not observed)'
        elif row.get('host') in LOCAL_PURPOSES:
            if row['host'] in DOWNLOAD_HOSTS:
                text+=' | Earlier local guide activity'
            elif category=='diagnostic_host_tls_accepted':
                text+=' | upstream forwarding disabled | Configured Purpose: '+LOCAL_PURPOSES[row['host']]
            else:
                text+=' | '+LOCAL_PURPOSES[row['host']]+'; no upstream forwarding'
            if row['host'] not in DOWNLOAD_HOSTS:text+=' | '+TELEMETRY_LOG_REFERENCES[row['host']]
        if row.get('stage') and not (category in TLS_LABELS and row['stage']=='tls_handshake'): text+=' | '+words(row['stage'])
        if row.get('peer_timeout'): text+=' | timeout'
        text+=repeat_text(row)
    elif event=='diagnostic_error': text='Diagnostic error | '+words(category)
    elif event=='startup': text='Privacy-filtered request logging ready'
    else: text='Unrecognized diagnostic event';level='WARNING'
    return display(component,text,level,row.get('utc') or fallback)


def _field_decode(value):
    if SAFE_WORD.fullmatch(value) and value not in ('true','false','null','NaN','Infinity'):
        return value
    return json.loads(value,parse_constant=lambda _: (_ for _ in ()).throw(ValueError('invalid diagnostic constant')))


def diagnostic_payload(line):
    # Docker --timestamps may add its own timestamp. The original record time wins.
    _, line = docker_timestamp(line)
    if line.startswith(DIAGNOSTIC_PREFIX):
        return line[len(DIAGNOSTIC_PREFIX):]
    if DIAGNOSTIC_MARKER not in line:
        return None
    head, fields = line.split(DIAGNOSTIC_MARKER,1)
    parts = head.split(' | ')
    if len(parts)!=3 or not parts[0].endswith(' UTC'):
        raise ValueError('malformed diagnostic header')
    stamp = parts[0][:-4].replace(' ','T')+'+00:00'
    if not UTC_RECORD.fullmatch(stamp) or parse_time(stamp) is None:
        raise ValueError('malformed diagnostic timestamp')
    row = {'utc':stamp}
    for item in fields.split(' | '):
        key, sep, value = item.partition('=')
        k = key[6:] if key.startswith('field.') else REVERSE_NAMES.get(key,key)
        if not sep or not FIELD_KEY.fullmatch(k) or k in row:
            raise ValueError('malformed or duplicate diagnostic field')
        row[k] = _field_decode(value)
    if row.get('schema') != 1 or not isinstance(row.get('event'),str):
        raise ValueError('invalid diagnostic schema')
    return json.dumps(row,separators=(',',':'),ensure_ascii=True)


def diagnostic_row(line):
    payload = diagnostic_payload(line)
    return json.loads(line if payload is None else payload)

def logging_error(line):
    if line.startswith(ERROR_PREFIX):
        try:
            row = json.loads(line[len(ERROR_PREFIX):])
            return isinstance(row, dict) and row.get('event') == 'logging_error'
        except ValueError:
            return False
    return False

# Log fixed descriptions only, without user or request fields.
VAULT_ACCESS_EVENTS = {
    'dashboard_sign_in': 'Data Farm sign-in successful',
    'vault_list_served': 'Feedback Vault opened',
    'vault_zip_response_completed': 'Encrypted feedback ZIP response completed',
}

def message(component, text, level='INFO'):
    print(f'{datetime.now(timezone.utc):%Y-%m-%d %H:%M:%S} UTC | {level} | {component} | {text}', flush=True)

SUITE_NAMES = {
    'validation.certificates.ExternalTLS': 'External hosting, HTTPS and client compatibility',
    'validation.acquisition.Operations': 'Acquisition, discovery and recovery',
    'validation.runtime.SupervisorTests': 'Resource inventory and unified hosting',
    'validation.runtime.Logging': 'Unified runtime and logging',
    'validation.storage.Configuration': 'Standalone deployment',
    'validation.storage.Console': 'Persistent storage and deployment management',
    'validation.discovery.Domains': 'Optional domain discovery and integration',
    'validation.management.Management': 'Management and lifecycle',
    'validation.vault.Storage': 'Encrypted feedback vault',
}

def suite_label(suite):
    return SUITE_NAMES.get(suite[0], 'Additional validation') if suite else 'Additional validation'

STAGE_LABELS = {
    'preload_dynamic_package_records': 'Preload dynamic package records',
    'load_resource_queues': 'Load resource queues',
    'initialize_catalog': 'Initialize resource catalog',
    'register_expected': 'Register expected resources',
    'import_local_history': 'Import local history',
    'preserve_visuals': 'Preserve visual resources',
    'preserve_packages': 'Preserve installation packages',
    'preserve_manifests': 'Preserve manifests',
    'preserve_static': 'Preserve static resources',
    'preserve_apis': 'Preserve API resources',
    'update': 'Refresh public device catalog',
    'report_coverage': 'Report resource coverage',
    'publish': 'Publish compatibility inventory',
}


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def report_record(component, row):
    """Runtime-only structured report; CLI JSON and persistent reports stay unchanged."""
    record={'utc':utc_now(),**row}
    # Structured audit/graph/cycle state is preserved at its existing source.
    print(compact_report(record) or component+' '+json.dumps(record,separators=(',',':')),flush=True)


def parse_time(value):
    try:
        stamp = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return stamp.astimezone(timezone.utc) if stamp.tzinfo is not None else None
    except (AttributeError, ValueError, TypeError):
        return None


def display(component, text, level='INFO', stamp=None):
    parsed = parse_time(stamp)
    timepart = parsed.strftime('%Y-%m-%d %H:%M:%S UTC') if parsed else '[timestamp unavailable]'
    return f'{timepart} | {level} | {component} | {text}'


def words(value):
    return str(value).replace('_', ' ')


# Fixed labels prevent arbitrary response header content from entering diagnostics.
MEDIA_LABELS=frozenset(('application/octet-stream','binary/octet-stream','application/json','application/manifest+json','application/javascript','application/x-javascript','text/javascript','text/plain','text/html','text/css','application/xml','text/xml','application/jose','application/jose+json','application/wasm','application/zip','application/x-zip-compressed','application/x-msdownload','application/x-msdos-program','application/x-msi','application/vnd.microsoft.portable-executable','application/x-msix','application/x-7z-compressed','application/vnd.ms-cab-compressed','image/png','image/jpeg','image/gif','image/webp','image/avif','image/svg+xml','image/x-icon','image/vnd.microsoft.icon','image/ico','audio/wav','audio/x-wav','audio/wave','audio/vnd.wave','audio/mpeg','video/mp4','video/webm','font/woff','font/woff2','font/ttf','font/otf','application/font-woff','application/font-woff2','application/x-font-ttf','application/x-font-woff','application/vnd.ms-fontobject'))


def safe_media_label(value):
    return value if isinstance(value,str) and value in MEDIA_LABELS else 'missing' if not value else 'other'


def update_resource_suffix(urls, limit=8):
    """Summarize independently verified update paths, with no raw query or private data."""
    from diagnostics import recovery_log_target
    if not isinstance(urls,list): return ''
    names=[]
    for u in urls:
        if not isinstance(u,str) or not u.startswith('https://') or '#' in u:continue
        if u=='https://apps.razer.com/api/release-notes?app=synapse&os=windows':target='apps.razer.com/api/release-notes (Synapse current)'
        elif '?' in u:continue
        else:target=recovery_log_target(u[8:])
        if target and len(target)<=240 and target not in names: names.append(target)
        if len(names)>=limit: break
    return (' | resources='+', '.join(names)+(f' | additional or protected={len(urls)-len(names)}' if len(urls)>len(names) else '')) if names else (f' | resource names withheld={len(urls)}' if urls else '')


def compact_report(row, fallback=None):
    event = row.get('event')
    stamp = row.get('utc') or row.get('finished') or row.get('finished_utc') or fallback
    def emit(component, text, level='INFO'):
        return display(component, text, level, stamp)
    if event in ('http','connection'):
        return console_diagnostic(row, stamp, include_group=True)
    if event == 'diagnostic_error':
        return emit('DIAGNOSTICS', 'Diagnostic classification failed | '+words(row.get('category')), 'ERROR')
    if event is None and set(row) == {'utc','method','status','category'}:
        # Existing opt-in request file has only these four fields; do not infer more.
        status=row['status']; category=row['category']
        level='ERROR' if type(status) is int and status>=500 else 'INFO' if status==403 and category in PRIVACY_REASONS|{'policy_rejected'} else 'WARNING' if type(status) is int and (status>=400 or status==0) else 'INFO'
        return emit('REQUEST FILE', f"{row['method']} {status if status else 'NO RESPONSE'} | {words(category)}", level)
    if event == 'startup':
        return emit('DIAGNOSTICS', f"Privacy-filtered console records active | public catalog={row.get('public_catalog_count')}")
    if event == 'recovery':
        result = row.get('result')
        reason = row.get('detail')
        if reason in (None,'none'):
            reason = {
                'upstream_404':'Resource unavailable (upstream or cached evidence)',
                'upstream_410':'Resource gone (upstream or cached evidence)',
                'available':'Verified recovery object available',
                'already_indexed':'Resource already indexed',
                'recovered':'Original resource preserved',
                'cooldown':'Retry cooldown active',
                'budget':'Recovery budget reached',
                'integrity_failed':'Recovery integrity check failed',
            }.get(result)
        detail = words(result).upper()
        if reason: detail += ' | ' + words(reason)
        mime=row.get('mime_diagnostic')
        if reason=='mime_mismatch' and isinstance(mime,dict):
            expected=mime.get('expected',[])
            if not isinstance(expected,list):expected=[]
            labels=','.join(sorted({safe_media_label(v) for v in expected[:32]})) or 'unspecified'
            received=mime.get('received');received=received if received in ('missing','other') else safe_media_label(received)
            hint=mime.get('payload')
            if hint not in ('html','wav','ico','png','jpeg','pe','json_like','unknown','unavailable'):hint='unknown'
            detail+=f' | expected MIME={labels} | received MIME={received} | payload hint={hint}'
        attempts=row.get('failure_attempts')
        if type(attempts) is int and attempts>=1:
            detail+=f' | failures={attempts}/{RECOVERY_FAILURE_LIMIT}'
            if attempts>=RECOVERY_FAILURE_LIMIT:detail+=' | automatic retry suspended'
        if row.get('historical_candidate') is not None: detail += f" | historical candidate={row['historical_candidate']}"
        if row.get('public_target') is not None:
            # Validate again when formatting archived or imported reports.
            from diagnostics import recovery_log_target
            target=recovery_log_target(row['public_target'])
            if target: detail+=' | resource='+target
        return emit('RECOVERY', detail, 'ERROR' if result == 'integrity_failed' else 'WARNING' if result == 'recovery_failed' else 'INFO')
    if event == 'maintenance':
        result = row.get('result')
        detail = f"{words(result).upper()} | trigger={row.get('trigger')} | exit={row.get('exit_code')}"
        begin, end = parse_time(row.get('started')), parse_time(row.get('finished'))
        if begin and end:
            seconds = (end-begin).total_seconds()
            detail += f' | wall-clock duration={seconds:.2f}s' if seconds >= 0 else ' | duration unavailable (clock adjusted)'
        detail += f" | next_delay={row.get('next_delay_seconds')}s"
        return emit('MAINTENANCE', detail, 'INFO' if result == 'pass_finished' else 'ERROR' if result == 'failed' else 'WARNING')
    if event == 'integrity':
        original, recovery = row['original'], row['recovery']
        detail = f"files={original['files']} | invalid={original['invalid']} | verified recovery={recovery['verified']} | failed recovery={recovery['failed']} | orphan objects={recovery['orphan_objects']}"
        if recovery.get('invalid_metadata'): detail+=f" | invalid recovery metadata={recovery['invalid_metadata']}"
        return emit('INTEGRITY', detail, 'ERROR' if any((original['invalid'],recovery['failed'],recovery['orphan_objects'],recovery.get('invalid_metadata',0))) else 'INFO')
    if row.get('mode') == 'dependency_graph_observation':
        up = row['counts']['upstream']
        detail=f"Upstream review | attempted={row['live_attempts']} | changed={up.get('changed_candidate',0)}"
        if not row['inventory_stable']:detail+=' | inventory changed'
        if row.get('resources_written',0):detail+=f" | unexpected writes={row['resources_written']}"
        return emit('DISCOVERY',detail,'WARNING' if not row['inventory_stable'] or row.get('resources_written',0) else 'INFO')
    if isinstance(row.get('stage'),dict) and row['stage'].get('mode') == 'isolated_staging':
        stage=row['stage']; activation=row.get('activation') or {}
        attempted=stage.get('attempted')
        if attempted is None and all(type(stage.get(k)) is int for k in ('documents_archived','package_candidates','unchanged_package_references')):
            attempted=sum(stage[k] for k in ('documents_archived','package_candidates','unchanged_package_references'))
        # Old archived reports may not record content-level changes. Never infer
        # an update from a generation switch or newly archived baseline object.
        groups=[entry['changed_urls'] for entry in (stage,activation) if isinstance(entry.get('changed_urls'),list)]
        urls=sorted({u for group in groups for u in group if isinstance(u,str)})
        changed=len(urls) if groups else activation.get('changed_resources',stage.get('changed_resources','unknown'))
        return emit('UPDATE',f"Package review | attempted={attempted if attempted is not None else 'unknown'} | changed={changed}"+update_resource_suffix(urls))
    return None


PREFIXES = ('RECOVERY ', 'MAINTENANCE ', 'INTEGRITY ', 'DISCOVERY ', 'STAGING ')


def docker_timestamp(line):
    first, sep, rest = line.partition(' ')
    if sep and 'T' in first and parse_time(first): return first, rest
    return None, line


def compact_line(line):
    """Read-only display of already privacy-filtered records; unknown data passes through."""
    fallback, body = docker_timestamp(line)
    try: payload = diagnostic_payload(body)
    except (ValueError,TypeError,KeyError): return line
    if payload is None:
        for prefix in PREFIXES:
            if body.startswith(prefix+'{'):
                payload = body[len(prefix):]
                break
        else:
            if body.startswith('{'): payload = body
            else:
                # Translate acquisition stage records for readable display.
                if ' | STAGE | ' in body:
                    before, stage = body.rsplit(' | STAGE | ',1)
                    if stage in STAGE_LABELS: return before+' | ACQUISITION | '+STAGE_LABELS[stage]
                return line
    try:
        row = json.loads(payload)
        if isinstance(row,dict): return compact_report(row, fallback) or line
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError):
        pass
    return line


def compact_stream(lines):
    """Also recognize contiguous pretty JSON; fail open on interleaving or truncation."""
    pending = []
    for raw in lines:
        line = raw.rstrip('\n')
        _, body = docker_timestamp(line)
        if pending:
            if body.startswith((' ', '\t')) or body == '}':
                pending.append(line)
                if body != '}' and len(pending) < 256: continue
                try:
                    row = json.loads('\n'.join(docker_timestamp(x)[1] for x in pending))
                    summary = compact_report(row, docker_timestamp(pending[0])[0]) if isinstance(row,dict) else None
                except (ValueError,TypeError,KeyError,AttributeError,OverflowError): summary = None
                if summary: yield summary
                else: yield from pending
                pending = []
                continue
            yield from pending
            pending = []
        if body == '{': pending = [line]
        else: yield compact_line(line)
    yield from pending


def export_diagnostics(lines):
    for raw in lines:
        line=raw.rstrip('\n')
        if logging_error(docker_timestamp(line)[1]):
            raise ValueError('console logging error; evidence may be incomplete')
        payload=diagnostic_payload(line)
        if payload is not None:
            row=json.loads(payload)
            if not isinstance(row,dict) or row.get('schema') != 1:
                raise ValueError('invalid diagnostic record')
            yield json.dumps(row,separators=(',',':'),ensure_ascii=True)


def main(argv=None):
    parser=argparse.ArgumentParser(description='Read-only console log presentation and diagnostic JSONL export')
    parser.add_argument('--jsonl',action='store_true',help='Recover full diagnostic records from structured or readable Docker logs')
    args=parser.parse_args(argv)
    try:
        for line in (export_diagnostics(sys.stdin) if args.jsonl else compact_stream(sys.stdin)):
            print(line,flush=True)
    except KeyboardInterrupt: return 0
    except (ValueError,TypeError,KeyError):
        print('ERROR: malformed diagnostic record or logging error; export incomplete',file=sys.stderr);return 1
    return 0

if __name__ == '__main__':raise SystemExit(main())
