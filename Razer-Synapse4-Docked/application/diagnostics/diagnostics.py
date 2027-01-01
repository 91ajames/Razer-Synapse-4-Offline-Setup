"""Privacy-filtered runtime diagnostics with optional detailed evidence."""
import os, re, ssl, threading, time
from urllib.parse import urlsplit, parse_qsl, urlencode, unquote
import external_tls as p
import dns_lists
import acquisition as a
import server
from log_display import (GUIDE_HOST, DOWNLOAD_HOSTS, PUBLIC_GUIDES, console_diagnostic, utc_now, diagnostic_endpoint, AWS_KINESIS_HOSTS,
                         AWS_KINESIS_OPERATIONS, LOCAL_PURPOSES, OFFLINE_HOSTS, public_service_path)
import feedback
import data_farm
from bypass import AXON_HOSTS
from tools.public_downloads import visible as visible_download

LOCK = threading.Lock()
TLS_REPEAT_INTERVAL = 30
TLS_REPEATS = {}
TELEMETRY_INTERVAL = 600
TLS_EOF_REPEAT_INTERVAL = 30
TELEMETRY_REPEATS = {}

METHODS = {'GET','HEAD','OPTIONS','POST','PUT','PATCH','DELETE'}
EXTRA = {
    'https://discovery3.razerapi.com/api/v1/endpoints',
    'https://discovery.razerapi.com/user/endpoints',
    'https://manifest-assets.razersynapse.com/Synapse/logo.png',
    'https://apps.razer.com/ff/appengine-prod-flags.jws',
    'https://apps.razer.com/alisha/workers/compiled-background-worker.js.map',
    'https://apps.razer.com/sophie/precache-manifest.fd1b5258bad2c72fbcd91bee6255bb8a.js',
    'https://apps.razer.com/synapse/alexa/',
    'https://apps.razer.com/synapse/macro/',
    'https://apps.razer.com/synapse/audio-visualizer/manifests/manifest-1.0.0.json',
    'https://apps.razer.com/synapse/chroma-connect/manifests/manifest-1.0.0.json',
}
for prefix in ('synapse/dashboard','chroma-app/dashboard','background-manager','notification-manager','systray/systrayv2','installer','alisha','app-launcher'):
    for suffix in ('','/','/index.html','/manifest.json','/installer-manifest.json','/service-worker.js','/favicon.ico'):
        EXTRA.add('https://apps.razer.com/'+prefix+suffix)
EXTRA.update('https://apps.razer.com/synapse/dashboard/'+x for x in ('favicon.svg','icon.ico','DualDongleCompatibleDevices.json','Synapse2Devices.json','Windows10Devices.json','XboxDevices.json','XboxHeadsets.json','AvailableDevices.json'))

def public_catalog():
    # Only bundled, reviewed project declarations, never client-supplied or live index data.
    r=server.compatibility.RULES
    urls=set(EXTRA)
    urls.update(u for u in a.STATIC_DISCOVERED | set(a.STATIC_KNOWN) | set(a.STATIC_REVISIONS) if a.static_base(u) and not a.observed_ui_scope(urlsplit(u).path))
    urls.update(a.EXPECTED); urls.update(a.MODULES); urls.update(a.API_BOOTSTRAP_URLS)
    urls.update("https://"+a.CDN+x for x in a.VISUALS)
    for key in ('revisions','pins','navigation','launcher','modules','retry','release_notes','release_api'):
        urls.update(r.get(key,()))
    for key in ('d','_','t'):
        urls.update('https://apps.razer.com'+x for x in r.get(key,()))
    result=set()
    for url in urls:
        q=urlsplit(url)
        if q.scheme=='https' and q.netloc in p.NAMES and re.fullmatch(r'/[A-Za-z0-9_./@+ -]{0,2047}',q.path) and not a.private_device_url(q._replace(query='',fragment='').geturl()) and not server.feedback.privacy(q.path, _EmptyHeaders(),q.netloc):
            result.add((q.netloc,q.path))
    return frozenset(result)

class _EmptyHeaders:
    def get_all(self,*args): return []

PUBLIC=public_catalog()
# Preserve the original strict policy even when hosting installs local-only
# device/cookie compatibility. This is a log disclosure boundary, not routing.
STRICT_LOG_PRIVACY=feedback.privacy


def pinned_public_path(host,path):
    """An exact reviewed static URL. Names such as profile-migration contain public UI files."""
    return (host=='apps.razer.com' and isinstance(path,str) and path.startswith('/') and
            '?' not in path and '#' not in path and
            'https://'+host+path in server.compatibility.RULES.get('audit_public_pins',{}))


def verified_public_path(host,path):
    """Revalidate an already verified observation, including the exact UI catalog."""
    return pinned_public_path(host,path) or observed_public_path(host,path)


# Logging-only declarations: do not expand PUBLIC, which is also used by the
# existing local navigation authorization policy. No new serving permissions.
MISS_DECLARED=frozenset((q.netloc,q.path) for u in (a.KNOWN_ADDITIONAL | a.HISTORICAL_UNAVAILABLE_RESOURCES |
    a.BUNDLED_LAUNCHER_BASES | a.BUNDLED_LAUNCHER_SCOPES | a.APP_LAUNCHER_RESOURCES |
    {x.rstrip('/') for x in a.BUNDLED_LAUNCHER_SCOPES} |
    {'https://apps.razer.com'+x for x in a.APP_PAGES | {'/favicon.ico','/release-patch-note','/release-patch-note/','/release-patch-note/index.html',feedback.ENDPOINT}})
    for q in (urlsplit(u),) if q.scheme=='https' and q.netloc in p.NAMES and
    re.fullmatch(r'/[A-Za-z0-9_./@+ -]{0,2047}',q.path) and
    not STRICT_LOG_PRIVACY(q.path,_EmptyHeaders(),q.netloc) and
    not a.private_device_url(q._replace(query='',fragment='').geturl()))
# Guard sensitive path components regardless of namespace.
# Exact reviewed declarations may contain public model IDs or public cache hashes.
PRIVATE_COMPONENT=re.compile(r'(?i)(?:^|[._-])(?:private|secret|password|passwd|credentials?|token|access[-_]?token|refresh[-_]?token|session|cookie|auth|oauth|accounts?|login|logout|users?|profiles?|identity|callback|sso|email|api[-_]?key|access[-_]?key|device[-_]?id|device[-_]?guid|serial|hwid|machine[-_]?id|container[-_]?id)(?:[._-]|$)')
ACCOUNT_ROUTE=re.compile(r'(?i)(?:^|/)(?:auth|oauth|accounts?|login|logout|session|token|users?|identity|callback|sso|credentials?|password|secret|email)(?:/|[._-]|$)')
TELEMETRY_ROUTE=re.compile(r'(?i)(?:^|/)(?:telemetry|analytics|metrics|servicelog)(?:/|[._-]|$)')
MIXED_ROOTS=frozenset(('/feedback/','/synapse/profiles/','/profile-migration/','/rz-user-profile-menu/'))
PUBLIC_ROOT_FILES=frozenset(('index.html','manifest.json','installer-manifest.json','service-worker.js','sw.js','sw.html','favicon.ico','favicon.svg'))
LAUNCHER_NAVIGATION=frozenset({'/app-launcher','/app-launcher/','/app-launcher/index.html'} |
    {path for u in a.BUNDLED_LAUNCHER_SCOPES for base in (urlsplit(u).path,)
     for path in (base,base.rstrip('/'),base+'index.html')})


def observed_path_protection(host,path):
    """A log disclosure decision only, independent of resource lookup/authorization.

    Ordinary directory and file names need no catalog, root or suffix declaration.
    Unknown values with sensitive structure remain protected; this is a heuristic,
    not proof that every possible opaque value is public.
    """
    if host not in p.NAMES or not isinstance(path,str): return 'invalid_target'
    if (host,path) in PUBLIC or (host,path) in MISS_DECLARED or path=='/healthz': return None
    if len(path)>2048 or not re.fullmatch(r'/[A-Za-z0-9_./@+~%-]*',path): return 'invalid_target'
    if re.search(r'%(?![0-9a-fA-F]{2})',path): return 'invalid_target'
    try: decoded=unquote(path,errors='strict')
    except (ValueError,UnicodeError): return 'invalid_target'
    # Keep the exact wire spelling for safe encodings; no encoded delimiters,
    # nested escapes, controls, query fragments, traversal or log injection.
    if not re.fullmatch(r'/[A-Za-z0-9_./@+~ -]*',decoded) or decoded.count('/')!=path.count('/') or '//' in decoded: return 'invalid_target'
    parts=decoded.strip('/').split('/') if decoded.strip('/') else []
    if any(part in ('.','..') for part in parts): return 'invalid_target'
    reason=STRICT_LOG_PRIVACY(decoded,_EmptyHeaders(),host)
    if reason: return reason
    if a.private_device_url('https://'+host+path): return 'device_identifier'
    if ACCOUNT_ROUTE.search(decoded) or decoded=='/api/emily' or decoded.startswith('/api/emily/'): return 'account_access'
    if TELEMETRY_ROUTE.search(decoded): return 'telemetry_route'
    for root in MIXED_ROOTS:
        if decoded.startswith(root):
            relative=decoded[len(root):]
            if relative and relative not in PUBLIC_ROOT_FILES and not relative.startswith(('static/','assets/')): return 'private_resource'
    for i,part in enumerate(parts):
        if PRIVATE_COMPONENT.search(part): return 'private_resource'
        # Public npm-style @scope and name@version are ordinary file paths;
        # email-shaped values are not.
        if re.search(r'(?i)[a-z0-9._+-]+@[a-z0-9.-]+\.[a-z]{2,}$',part): return 'account_identifier'
        stem=part.split('.',1)[0]
        if re.fullmatch(r'[0-9]{8,}',stem): return 'possible_identifier'
        if re.search(r'(?i)eyJ[a-z0-9_-]{12,}\.',part): return 'possible_identifier'
        # Launcher scope IDs are application directory names, not account IDs.
        # Preserve the full ordinary scope; keep other long opaque strings
        # protected unless they look like standard content-hashed asset names.
        launcher_scope=(i==1 and parts[0]=='app-launcher' and re.fullmatch(r'[A-Za-z0-9_-]{1,64}',part))
        hashed_asset=re.fullmatch(r'(?:main|runtime|precache-manifest|[0-9]{1,6})\.[a-fA-F0-9]{8,64}(?:\.[A-Za-z0-9_-]+){1,4}',part)
        if not launcher_scope and not hashed_asset and (re.fullmatch(r'[A-Za-z0-9_-]{24,}',stem) and any(c.isdigit() for c in stem) or re.search(r'[A-Za-z0-9_-]{40,}',part)): return 'possible_identifier'
    return None


def observed_public_path(host,path):
    return observed_path_protection(host,path) is None


def declared_log_target(target):
    """Exact bundled public base path only; never copy arbitrary console targets.

    The observed API root is a logging-only label, not a recovery or serving rule.
    Callers must remove query strings themselves; this function rejects them.
    """
    if not isinstance(target,str) or len(target)>2048 or '?' in target or '#' in target:
        return None
    host,sep,relative=target.partition('/')
    path=sep+relative
    if not sep or (host,path) not in PUBLIC and (host,path) not in MISS_DECLARED and (host,path)!=('apps.razer.com','/api/'):
        return None
    if not observed_public_path(host,path) or STRICT_LOG_PRIVACY(path,_EmptyHeaders(),host) or a.private_device_url('https://'+target):
        return None
    return target


# Recovery-only exception for descriptive, content-hashed default media.
# The caller still needs independent catalog/verified-record provenance. A
# public-looking filename alone never grants recovery or client-log permission.
def default_static_asset(host,path):
    from graph_discovery import PREFIXES
    if host!='apps.razer.com':return False
    parent,sep,name=path.rpartition('/')
    if not sep or not parent.endswith('/static/media') or not any(parent.startswith(root) for root in PREFIXES):return False
    # Every directory must pass the original protection policy. Do not relax
    # account/profile directories, telemetry, traversal or opaque directory IDs.
    if observed_path_protection(host,parent+'/asset.svg') is not None:return False
    match=re.fullmatch(r'([A-Za-z][A-Za-z0-9_-]{0,159})\.([a-fA-F0-9]{8,64})\.(?:svg|png|jpe?g|gif|webp|avif|ico|wav|mp4|webm|woff2?|ttf)',name)
    if not match:return False
    stem=match[1];words=re.split(r'[-_]',stem.lower())
    # Reject opaque identifiers and long numeric runs, even within asset stems.
    if not all(re.fullmatch(r'[a-z][a-z0-9]{0,23}|[0-9]{1,6}[a-z]{0,3}',word) and not re.search(r'[0-9]{7,}',word) and (not any(c.isdigit() for c in word) or len(word)<=16) for word in words):return False
    if re.search(r'(?i)eyJ[a-z0-9_-]{12,}',stem):return False
    # Profile is an ordinary UI noun only when accompanied by a graphic/selector
    # label; every other private component is still rejected.
    if any(word in ('profile','profiles') for word in words):
        if not set(words)&{'icon','sel','selector','default','graphic','image','button','background'}:return False
        stem=re.sub(r'(?i)(?<![A-Za-z0-9])profiles?(?![A-Za-z0-9])','graphic',stem)
    return not PRIVATE_COMPONENT.search(stem)


def recovery_log_target(target):
    """Render an already evidenced public recovery path without changing routing.

    Producers must establish catalog or verified-record provenance before calling
    this filter. Imported logs receive the same path/privacy checks, not a new
    assertion that the resource was independently declared.
    """
    declared=declared_log_target(target)
    if declared: return declared
    if not isinstance(target,str): return None
    from recovery import scope
    url='https://'+target
    if not scope(url,{url}): return None
    host,sep,relative=target.partition('/')
    path=sep+relative
    if not sep or STRICT_LOG_PRIVACY(path,_EmptyHeaders(),host):return None
    reason=observed_path_protection(host,path)
    if reason is not None and not (reason in ('possible_identifier','private_resource') and default_static_asset(host,path)):
        return None
    return target


def path_protection(host,target,category):
    """Fixed reasons only, never raw credentials or request values."""
    if category in ('host_rejected','host_sni_mismatch','invalid_target'): return category
    reason=STRICT_LOG_PRIVACY(target,_EmptyHeaders(),host)
    if reason in ('account_identifier','device_identifier','invalid_target'): return reason
    reason=observed_path_protection(host,target.partition('?')[0])
    if reason: return reason
    if category=='account_credentials': return 'account_credentials'
    return 'path_not_available'


def navigation_log_query(path,query):
    """Approved public selectors for diagnostics only, never a new alias rule."""
    release=path in ('/release-patch-note','/release-patch-note/','/release-patch-note/index.html')
    launcher=path in LAUNCHER_NAVIGATION
    if not (release or launcher): return None,None
    if not query: return None,'no_navigation_query'
    if len(query)>512 or re.search(r'%(?![0-9a-fA-F]{2})',query): return None,'navigation_query_protected'
    try:
        fields=parse_qsl(query,keep_blank_values=True,strict_parsing=True,max_num_fields=8,errors='strict')
        if len(dict(fields))!=len(fields): return None,'navigation_query_protected'
        values={}
        for key,value in fields:
            if launcher and key=='apps' and value in a.PUBLIC_LAUNCHER_APPS: values[key]=value
            elif release:
                if key=='org_app_name' and re.fullmatch(r'(?:synapse|synapse4|synapse 4|razer synapse(?: 4)?|chroma|chroma-app|chroma app|razer chroma(?: app)?)',value,re.I): values[key]=value
                elif key=='app_name' and value in ('synapse-release-patch-notes','chroma-release-patch-notes','chroma-app-release-patch-notes'): values[key]=value
                elif key=='version' and re.fullmatch(r'[0-9]{1,12}(?:\.[0-9]{1,12}){1,4}',value): values[key]=value
                elif key=='app' and value in ('synapse','chroma','chroma-app'): values[key]=value
                elif key=='os' and value=='windows': values[key]=value
        return (urlencode(sorted(values.items())) if values else None,
                'navigation_query_protected' if len(values)!=len(fields) else None)
    except (ValueError,UnicodeError): return None,'navigation_query_protected'


def indexed_log_path(handler,host,status):
    if status not in (200,206) or getattr(handler,'command',None) not in ('GET','HEAD','OPTIONS'): return None
    source=getattr(handler,'verified_resource_source',None)
    if not isinstance(source,str) or len(source)>8192: return None
    try:
        q=urlsplit(source)
        if q.scheme!='https' or q.netloc!=host or q.fragment: return None
        if STRICT_LOG_PRIVACY(q.path+('?' + q.query if q.query else ''),_EmptyHeaders(),host): return None
        pin=server.compatibility.RULES.get('audit_public_pins',{}).get(q._replace(query='').geturl())
        if not q.query and pin and pin==getattr(handler,'verified_resource_sha256',None):return q.path
        # A protected name needs the matching server-side pin above. Merely
        # finding its name in the catalog is insufficient for a delivery.
        return q.path if observed_public_path(host,q.path) else None
    except (ValueError,TypeError,UnicodeError): return None


def public_release_query(query):
    # Only a bounded, complete public app/OS/version tuple. No arbitrary query
    # strings, unknown keys, duplicates, encoded values, or partial disclosure.
    if not isinstance(query,str) or len(query)>128: return None
    fields=query.split('&')
    if len(fields) not in (2,3): return None
    pairs=[field.split('=',1) for field in fields]
    if any(len(pair)!=2 for pair in pairs): return None
    values=dict(pairs)
    if len(values)!=len(fields) or set(values) not in ({'app','os'},{'app','os','version'}): return None
    if values['app'] not in ('synapse','chroma','chroma-app') or values['os']!='windows': return None
    if 'version' in values and not re.fullmatch(r'[0-9]{1,12}(?:\.[0-9]{1,12}){1,4}',values['version']): return None
    return '&'.join(key+'='+values[key] for key in ('app','os','version') if key in values)


def summary_public_path(row):
    # Validate catalog paths and verified resource delivery attribution.
    host,resource=row.get('host'),row.get('public_path')
    if row.get('category') in ('online_guide','guide_unavailable'):
        return (host==GUIDE_HOST and isinstance(resource,str) and resource in PUBLIC_GUIDES and
                row.get('transport')=='https' and row.get('method') in ('GET','HEAD') and
                row.get('status')==(200 if row['category']=='online_guide' else 503))
    if host in DOWNLOAD_HOSTS and resource is not None:
        return visible_download(row.get('transport'), row.get('method'), resource, row.get('status'), host)
    if host==dns_lists.LOCAL_HOST:
        return (resource in dns_lists.LINKS and row.get('transport')=='http' and
                row.get('method') in ('GET','HEAD') and row.get('status')==200 and row.get('category')=='served')
    if (host,resource)==('apps.razer.com',feedback.ENDPOINT) and row.get('method')=='POST' and row.get('transport')=='https':
        status=row.get('status')
        if type(status) is int and status in feedback.OUTCOMES and row.get('category')==feedback.OUTCOMES[status]:
            return True
    return resource is None or (isinstance(resource,str) and (
        (host,resource) in PUBLIC or (host in p.NAMES and resource=='/healthz') or
        (row.get('public_path_verified') is True and row.get('status') in (200,206) and verified_public_path(host,resource)) or
        (row.get('public_path_observed') is True and type(row.get('status')) is int and 400<=row['status']<=599 and
         (observed_public_path(host,resource) or (row['status'] in (403,404) and pinned_public_path(host,resource))))))

def extended_enabled():
    return os.environ.get('MIRROR_DIAGNOSTICS_ENABLED','0') == '1'

def _emit_record(record, *, console=True, detail=True):
    if console: print(console_diagnostic(record),flush=True)
    if detail and extended_enabled():
        # Optional full evidence is stored separately from the request summary file.
        if not feedback.extended_diagnostic(record):
            print(console_diagnostic({'utc':record['utc'],'event':'diagnostic_error','category':'file_write_failed'}),flush=True)


def _flush_tls(now, force=False):
    # Called with LOCK held. First observation is already recorded; every
    # subsequent occurrence belongs to exactly one repeat summary.
    for host, (started, count) in list(TLS_REPEATS.items()):
        if force or now-started >= TLS_REPEAT_INTERVAL:
            if count:
                record=dict(schema=1,utc=utc_now(),event='connection',category='tls_sni_or_callback',
                            stage='tls_handshake',host=host,peer_timeout=False,repeat_count=count,
                            window_seconds=max(0,min(TLS_REPEAT_INTERVAL,int(now-started))))
                data_farm.repeat(('connection',host,'tls_sni_or_callback'),record)
                _emit_record(record)
            del TLS_REPEATS[host]


def _telemetry_key(row):
    host=row.get('host')
    # EOF is informational only: preserve every warning, timeout and detailed
    # record. Group by the already-approved SNI name, or unattributed EOF.
    if (row['event']=='connection' and row.get('category')=='tls_peer_eof'
            and row.get('stage')=='tls_handshake' and not row.get('peer_timeout')
            and (host is None or host in p.TLS_NAMES or host in DOWNLOAD_HOSTS)):
        return ('connection',host,'tls_peer_eof')
    if host not in LOCAL_PURPOSES: return None
    if (row['event']=='connection' and row.get('category')=='diagnostic_host_tls_accepted'
            and row.get('stage')=='tls_handshake' and not row.get('peer_timeout')):
        return ('connection',host,'diagnostic_host_tls_accepted')
    if (row['event']=='http' and row.get('category')=='diagnostic_host_blocked'
            and row.get('status')==403 and row.get('body_bytes_written')==0
            and row.get('body_write_complete') is True
            and row.get('transport') in ('http','https') and row.get('method') in METHODS|{'OTHER'}):
        endpoint=diagnostic_endpoint(host,row.get('diagnostic_endpoint_observed'))
        operation=row.get('diagnostic_operation')
        if not (host in AWS_KINESIS_HOSTS and endpoint=='/' and row['method']=='POST'
                and operation in AWS_KINESIS_OPERATIONS.values()): operation=None
        return ('http',host,row['transport'],row['method'],endpoint,operation)
    return None


def _flush_telemetry(now, force=False):
    # Aggregate console counts only; optional detailed records remain individual.
    for key,(started,count) in list(TELEMETRY_REPEATS.items()):
        interval=TLS_EOF_REPEAT_INTERVAL if key[0]=='connection' and key[2]=='tls_peer_eof' else TELEMETRY_INTERVAL
        if not force and now-started<interval: continue
        if count:
            event,host,*rest=key
            record=dict(schema=1,utc=utc_now(),event=event,host=host,
                        repeat_count=count,window_seconds=max(0,min(interval,int(now-started))))
            if event=='http':
                transport,method,endpoint,operation=rest
                record.update(category='diagnostic_host_blocked',status=403,transport=transport,method=method,
                              public_path=None,diagnostic_endpoint_observed=endpoint,diagnostic_operation=operation,
                              body_bytes_written=0,body_write_complete=True)
            else:
                record.update(category=rest[0],stage='tls_handshake')
            data_farm.repeat(key,record)
            _emit_record(record,detail=False)
        if count and not force:
            TELEMETRY_REPEATS[key]=(now,0)
        else:
            del TELEMETRY_REPEATS[key]


def flush_repeats(force=False):
    with LOCK:
        now=time.monotonic()
        _flush_tls(now,force)
        _flush_telemetry(now,force)


def emit(event, **fields):
    # Only fixed enums, bounded numbers and privacy-screened paths reach this sink.
    record={'schema':1,'utc':utc_now(),'event':event,**fields}
    with LOCK:
        if (event=='connection' and fields.get('category')=='tls_sni_or_callback'
                and fields.get('stage')=='tls_handshake' and fields.get('host') in AXON_HOSTS
                and fields.get('peer_timeout') is False):
            now=time.monotonic()
            _flush_tls(now)
            host=fields['host']
            previous=TLS_REPEATS.get(host)
            started,count=(previous[0],previous[1]+1) if previous else (now,0)
            TLS_REPEATS[host]=(started,count)
            data_farm.observe(('connection',host,'tls_sni_or_callback'),count)
            if previous:
                return
        key=_telemetry_key(record)
        if key is not None:
            now=time.monotonic()
            _flush_telemetry(now)
            previous=TELEMETRY_REPEATS.get(key)
            started,count=(previous[0],previous[1]+1) if previous else (now,0)
            TELEMETRY_REPEATS[key]=(started,count)
            data_farm.observe(key,count)
            if previous:
                _emit_record(record,console=False)
                return
        _emit_record(record)

# One allowance per resource host, charged once per distinct public path.
# Method, status and transport still have independent counters in Data Farm.
FARM_PATH_LIMIT = 16384
FARM_PATHS = {}
SERVICE_PATH_LIMIT = 128
SERVICE_PATHS = {}
LEGACY_MANIFEST_PATHS = frozenset((
    '/api/legacy/i6YU3mug/product/get', '/api/legacy/yriWYWTy/product/get',
    '/api/legacy/O1MFnpKa/prod/productlist/get',
))


def observed_route(handler, info, path, status):
    """Check the original target before labeling a public 403 or 404 branch."""
    host = info.get('host')
    target = getattr(handler, 'path', '')
    wire = getattr(handler, 'requestline', '').split()
    if (host not in p.NAMES or len(wire) != 3 or wire[1] != target or
            target.partition('?')[0] != path):
        return False
    if pinned_public_path(host,path):
        return True
    if not observed_public_path(host,path):
        return False
    if path == '/':
        return target == '/'
    if host == 'apps.razer.com':
        if public_service_path(path):
            return True
        if re.fullmatch(r'/synapse/products/[1-9][0-9]{0,3}/(?:ui|mw)/(?:index\.html|manifest\.json|service-worker\.js|lighting-manifests/DeviceManifest_[0-9]{1,4}_[0-9]{1,3}\.json)',path):
            return True
    if status != 403:
        return False
    if host == 'manifest.razerapi.com' and info.get('method') == 'POST':
        return path in LEGACY_MANIFEST_PATHS and info.get('legacy_manifest_post') is True
    return False



def farm_response(handler, info, status, complete):
    """Count responses once, separately from TLS and grouped log repetitions."""
    if not data_farm.ACTIVE or type(status) is not int or not 200 <= status <= 599:
        return
    if getattr(handler,'farm_service',None)!='razer':
        return
    if (info.get('category') == 'diagnostic_host_blocked' and status == 403
            and handler.body_written == 0 and complete is True
            and info.get('host') in LOCAL_PURPOSES):
        # emit() owns this group and also tracks its pending console window.
        return
    method, transport = info.get('method'), info.get('transport')
    if method not in METHODS | {'OTHER'} or transport not in ('http', 'https'):
        return
    host, path = info.get('host'), info.get('public_path')
    offline = data_farm.outcome(status)=='razer_local'
    label = None
    if host in p.NAMES and isinstance(path, str) and len(path) <= 320:
        # Only reviewed names, observed public route shapes and verified
        # records qualify. No query value or arbitrary path becomes a key.
        if (path == '/healthz' or declared_log_target(host + path) or
                (status in (403,404) and observed_route(handler, info, path, status)) or
                (info.get('public_path_verified') is True and
                 indexed_log_path(handler, host, status) == path and
                 verified_public_path(host, path))):
            label = path
    elif host in DOWNLOAD_HOSTS and visible_download(transport, method, path, status, host):
        label = path
    elif host not in p.TLS_NAMES:
        return
    with LOCK:
        if label:
            paths = FARM_PATHS.setdefault(host, set())
            if len(paths) < FARM_PATH_LIMIT:
                paths.add(label)
            elif label not in paths:
                label = None
        kind = 'local' if offline else 'request'
        if offline and host in DOWNLOAD_HOSTS and label and getattr(handler,'download_saved',False):
            kind='acquired'
        data_farm.observe((kind, host, transport, method, label, status), 0)


def describe_basic(handler,status):
    headers=getattr(handler,'headers',_EmptyHeaders())
    target=getattr(handler,'path','')
    secure=isinstance(handler.connection,ssl.SSLSocket)
    hosts=headers.get_all('Host',[]) or []
    host=hosts[0].lower().removesuffix(':443' if secure else ':80') if len(hosts)==1 else ''
    method=getattr(handler,'command',None)
    observed_host=getattr(handler.connection,'mirror_name',None) if secure else host
    if p.diagnostic_request(handler):
        candidates={h.lower().removesuffix(':443').removesuffix(':80').removesuffix(':8443') for h in hosts} & p.DENIED_HOSTS
        diagnostic_host=observed_host if observed_host in p.DENIED_HOSTS else next(iter(candidates)) if len(candidates)==1 else None
        info=dict(method=method if method in METHODS else 'OTHER',transport='https' if secure else 'http',host=diagnostic_host,public_path=None,category='no_http_response' if status is None else 'diagnostic_host_blocked',path_protection='path_not_available' if status is None else 'telemetry_route')
        # Compare the raw token too: Python may normalize leading double slashes.
        raw=getattr(handler,'requestline','').split()
        candidate=target.partition('?')[0] if diagnostic_host in OFFLINE_HOSTS else target
        endpoint=diagnostic_endpoint(diagnostic_host,candidate)
        if status==403 and host==observed_host==diagnostic_host and endpoint and len(raw)==3 and raw[1]==target:
            if diagnostic_host in OFFLINE_HOSTS and endpoint!='/':
                # Limit the number of live repeat windows for each new host.
                with LOCK:
                    known=SERVICE_PATHS.setdefault(diagnostic_host,set())
                    if len(known)>=SERVICE_PATH_LIMIT and endpoint not in known:
                        return info
                    known.add(endpoint)
            info['diagnostic_endpoint_observed']=endpoint
            if diagnostic_host in AWS_KINESIS_HOSTS and endpoint=='/' and method=='POST':
                targets=headers.get_all('X-Amz-Target',[]) or []
                if len(targets)==1 and targets[0] in AWS_KINESIS_OPERATIONS:
                    info['diagnostic_operation']=AWS_KINESIS_OPERATIONS[targets[0]]
        return info
    # Identify only successfully served list paths. Normalize literal IPv4 to
    # the canonical local service name; never retain the address from Host.
    if (not secure and dns_lists.list_host(host) and method in ('GET','HEAD') and
            status==200 and target in dns_lists.LINKS and getattr(handler,'dns_list_path',None)==target):
        return dict(method=method,transport='http',host=dns_lists.LOCAL_HOST,public_path=target,category='served')
    if secure and host == observed_host and host in DOWNLOAD_HOSTS:
        public=target if (visible_download('https', method, target, status, host)
                          and (status in (404,503) or target in PUBLIC_GUIDES or getattr(handler,'download_path',None)==target)
                          and getattr(handler,'requestline','').split()[1:2]==[target]) else None
        reason={200:'served',206:'served',403:'forbidden_other',404:'unresolved_resource',
                416:'range_rejected',503:'integrity_or_availability'}.get(status,'other_status')
        return dict(method=method if method in METHODS else 'OTHER',transport='https',host=host,
                    public_path=public,category=reason)
    host_ok=host in p.NAMES
    sni_ok=not secure or host==getattr(handler.connection,'mirror_name',None)
    # The fixed feedback endpoint is safe to name only for outcomes recorded by
    # local intake, not arbitrary POST successes or unvalidated targets.
    outcome=getattr(handler,'feedback_outcome',None)
    if (secure and host_ok and sni_ok and host=='apps.razer.com' and method=='POST'
        and target==feedback.ENDPOINT and isinstance(outcome,tuple) and len(outcome)==2
        and outcome[0]==status and status in feedback.OUTCOMES):
        info=dict(method='POST',transport='https',host=host,public_path=feedback.ENDPOINT,category=feedback.OUTCOMES[status])
        if type(outcome[1]) is bool and status in (200,422):info['feedback_attachment']=outcome[1]
        return info
    # Do not publish arbitrary raw targets, query values, header values or exception messages.
    path,sep,query=target.partition('?')
    resource=path if host_ok and sni_ok and ((host,path) in PUBLIC or path=='/healthz') else None
    # Attribute verified resources independently of the diagnostic catalog.
    verified=indexed_log_path(handler,host,status) if host_ok and sni_ok and resource is None else None
    resolved=False
    if resource is None and verified:
        resource=verified
        resolved=resource!=path
    # A missing resource does not require a successful serving record for logging.
    # Ordinary safe paths require neither a declaration nor a recognized namespace.
    observed=False
    if resource is None and host_ok and sni_ok and type(status) is int and 400<=status<=599:
        if observed_public_path(host,path) or (status in (403,404) and pinned_public_path(host,path)
                and getattr(handler,'requestline','').split()[1:2]==[target]):
            resource=path; observed=True
    # The actual serving policy already ran; only classify a forbidden outcome here.
    privacy=server.feedback.privacy(target,headers,host) if host_ok and status==403 and sni_ok else None
    if status==403:
        if not host_ok: reason='host_rejected'
        elif not sni_ok: reason='host_sni_mismatch'
        elif privacy: reason=privacy
        elif method=='POST': reason='post_disabled'
        elif method=='OPTIONS': reason='cors_policy'
        else: reason='forbidden_other'
    elif status==404:
        miss=a.maintenance_miss('https://'+host+path,server.ROOT.parent) if host_ok and sni_ok and resource==path and not sep and method in ('GET','HEAD') and not server.feedback.privacy(target,headers,host) else None
        reason='upstream_%d_confirmed'%miss if miss else 'unresolved_resource'
    elif status==503: reason='recovery_pending' if getattr(handler,'recovery_pending',False) else 'integrity_or_availability'
    elif status==416: reason='range_rejected'
    elif status==400: reason='bad_request'
    elif status==405: reason='method_rejected'
    elif status in (200,206,301): reason='served'
    elif status is None: reason='no_http_response'
    else: reason='other_status'
    info=dict(method=method if method in METHODS else 'OTHER',transport='https' if secure else 'http',host=host if host_ok else None,public_path=resource,category=reason)
    if (status==403 and method=='POST' and host=='manifest.razerapi.com'
            and reason=='post_disabled' and target in LEGACY_MANIFEST_PATHS):
        info['legacy_manifest_post']=True
    if verified and resource==verified: info['public_path_verified']=True
    if observed: info['public_path_observed']=True
    if not resource:
        info['path_protection']=path_protection(host,target,reason) if host_ok and sni_ok else ('host_rejected' if not host_ok else 'host_sni_mismatch')
    elif status in (403,404,503) and sep:
        protected=STRICT_LOG_PRIVACY(target,_EmptyHeaders(),host)
        if protected in ('account_identifier','device_identifier','invalid_target') and protected!=reason:
            info['protected_query']=protected
    if host_ok and sni_ok and resource==path and host=='apps.razer.com' and status in (200,206,301,403,404,503):
        navigation,shape=navigation_log_query(path,query)
        if navigation: info['public_navigation_query']=navigation
        if shape and (sep or status in (404,503)): info['navigation_query_shape']=shape
    if resolved: info['resolved_source']=True
    if getattr(handler,'local_representation',None)==server.compatibility.WIFI_LAYOUT_REPRESENTATION:
        info['local_representation']=server.compatibility.WIFI_LAYOUT_REPRESENTATION
    # Fixed evidence-derived fingerprint; no body content logged and no claim of app-specific correctness.
    if host=='apps.razer.com' and path=='/api/release-notes' and status==200 and getattr(handler,'verified_resource_sha256',None)==server.compatibility.AUDIT_RELEASE_DIGEST:
        info['release_payload_shared']=True
    if host=='apps.razer.com' and path in ('/profile-migration/','/profile-migration/index.html','/synapse/macro/static/media/macro.eba30c35.ico') and status in (403,404) and sep:
        # Record only fixed public query-key categories, never values or arbitrary keys.
        allowed=frozenset(('app','app_name','org_app_name','d','_','t','timestamp','v','version','cacheBust','cache_bust','cachebuster','__WB_REVISION__'))
        try:
            fields=parse_qsl(query,keep_blank_values=True,strict_parsing=True,max_num_fields=12,errors='strict')
            info['audit_query_keys']=','.join(sorted({k for k,v in fields if k in allowed})) or 'none'
            info['audit_other_keys']=sum(k not in allowed for k,v in fields)
        except (ValueError,UnicodeError):info['audit_query_keys']='unparseable'
    if host_ok and sni_ok and host=='apps.razer.com' and path=='/api/release-notes' and status in (200,404) and sep:
        public_query=public_release_query(query)
        if public_query: info['public_release_query']=public_query
    # Error diagnostics identify query shape without recording arbitrary values.
    if status in (404,503) and host_ok and sni_ok and resource==path and not info.get('public_release_query') and not info.get('public_navigation_query') and not info.get('navigation_query_shape'):
        shape=('no_query' if not sep else 'cache_buster' if re.fullmatch(r'(?:d|_|t|timestamp)=[0-9]{13}',query) else 'workbox_revision' if re.fullmatch(r'__WB_REVISION__=[a-fA-F0-9]{1,128}',query) else 'other_query')
        if host=='apps.razer.com' and path=='/synapse/assets/index.json':
            info['index_request_shape']=shape
            if shape=='other_query': info['index_query_details']=a.public_json_query_details(query)
        elif sep: info['miss_query_shape']=shape
    return info

def describe(handler,status):
    # Detailed research classification is reached only when diagnostics are enabled.
    info=describe_basic(handler,status)
    if p.diagnostic_request(handler):
        return dict(info,query_present=False,alias_declaration='none',credential_headers={'cookie':False,'authorization':False,'proxy_authorization':False})
    headers=getattr(handler,'headers',_EmptyHeaders())
    target=getattr(handler,'path','')
    host=info['host']; resource=info['public_path']; sep='?' in target
    flags={'cookie':bool(headers.get_all('Cookie')),'authorization':bool(headers.get_all('Authorization')),'proxy_authorization':bool(headers.get_all('Proxy-Authorization'))}
    alias='none'
    if resource and sep:
        # Declaration only, not proof of resolution. Never emit query contents.
        try:
            url='https://'+host+target
            if any(server.compatibility.candidates(url)) or any(server.compatibility.release_api_candidates(url)): alias='bundled_declared'
            elif server.dynamic.split_revision(url) and any(url in loader.rows for loader in (server.dynamic.LOADER,server.dynamic.GRAPH_LOADER)): alias='dynamic_loaded_snapshot'
            else: alias='unrecognized_query'
        except (OSError,ValueError,TypeError,AttributeError): alias='classification_unavailable'
    return dict(info,query_present=bool(sep),alias_declaration=alias,credential_headers=flags)

class BodyCounter:
    def __init__(self, stream, owner): self.stream,self.owner=stream,owner
    def write(self,data):
        n=self.stream.write(data)
        self.owner.body_written+=n if isinstance(n,int) else 0
        return n
    def __getattr__(self,name): return getattr(self.stream,name)

class DiagnosticHandler(p.ClientHandler):
    def handle_one_request(self):
        self.download_saved=False
        self.download_path=None
        self.farm_read=False
        self.farm_delivered=False
        self.dns_list_path=None; self.statuses=[]; self.declared=None; self.body_written=0; self.command=None; self.raw_requestline=b''
        self.headers=_EmptyHeaders(); self.path=''; self.privacy_category=None; self.verified_resource_source=None; self.verified_resource_sha256=None; self.local_representation=None; self.recovery_pending=False; self.transfer_failure=None; self.feedback_outcome=None
        original=self.wfile; start=time.monotonic(); interrupted=False
        try:
            super().handle_one_request()
        except (OSError,ssl.SSLError):
            interrupted=True; self.close_connection=True
        finally:
            self.wfile=original
            if interrupted or (not self.farm_read and (self.statuses or getattr(self,'raw_requestline',b''))):
                try:
                    status=self.statuses[0] if self.statuses else None
                    extended=extended_enabled()
                    info=describe(self,status) if extended else describe_basic(self,status)
                    expected=0 if self.command=='HEAD' else self.declared
                    if extended: info.update(additional_responses=max(0,len(self.statuses)-1),declared_content_length=self.declared)
                    complete=(expected==self.body_written and not interrupted and not self.transfer_failure) if expected is not None else None
                    if complete is False and status in (200,206):
                        info['transfer_failure']=self.transfer_failure or ('connection_interrupted' if interrupted else 'byte_count_mismatch')
                        info['expected_body_bytes']=expected
                    # Observation history is independent of optional diagnostic files.
                    if status==404:
                        import unresolved
                        try: unresolved.observe_http(self,status,info)
                        except (OSError,ValueError,TypeError,AttributeError): pass
                    farm_response(self, info, status, complete)
                    # A mismatched diagnostic Host on a local service is still logged,
                    # but must never start or extend a Razer telemetry window.
                    if getattr(self,'farm_service',None)=='excluded' and info.get('category')=='diagnostic_host_blocked':
                        info['host']=None
                    emit('http',status=status,body_bytes_written=self.body_written,body_write_complete=complete,elapsed_ms=round((time.monotonic()-start)*1000),**info)
                except Exception:
                    emit('diagnostic_error',category='classification_failed')
    def log_request(self,code='-',size='-'):
        # Record response status before headers; defer logging until transfer completion.
        self.statuses.append(int(code) if isinstance(code,int) or str(code).isdigit() else None)
    def send_header(self,keyword,value):
        if keyword.lower()=='content-length' and len(self.statuses)==1:
            try: self.declared=int(value)
            except (ValueError,TypeError): self.declared=None
        super().send_header(keyword,value)
    def end_headers(self):
        # Count only body writes successfully returned by the socket writer, not headers.
        if isinstance(self.wfile,BodyCounter): self.wfile=self.wfile.stream
        super().end_headers()
        self.wfile=BodyCounter(self.wfile,self)

def tls_failure_category(exc):
    """Classify a handshake failure using fixed enums, never exception text."""
    return {
        'TLSV1_ALERT_UNKNOWN_CA':'tls_peer_unknown_ca',
        'SSLV3_ALERT_BAD_CERTIFICATE':'tls_peer_bad_certificate',
        'SSLV3_ALERT_CERTIFICATE_UNKNOWN':'tls_peer_bad_certificate',
        'SSLV3_ALERT_CERTIFICATE_EXPIRED':'tls_peer_bad_certificate',
        'SSLV3_ALERT_CERTIFICATE_REVOKED':'tls_peer_bad_certificate',
        'SSLV3_ALERT_UNSUPPORTED_CERTIFICATE':'tls_peer_bad_certificate',
        'SSLV3_ALERT_HANDSHAKE_FAILURE':'tls_peer_handshake_alert',
        'CALLBACK_FAILED':'tls_sni_or_callback',
        'UNEXPECTED_EOF_WHILE_READING':'tls_peer_eof',
        'HTTP_REQUEST':'tls_plain_http',
        'WRONG_VERSION_NUMBER':'tls_protocol_mismatch',
        'UNSUPPORTED_PROTOCOL':'tls_protocol_mismatch',
        'TLSV1_ALERT_PROTOCOL_VERSION':'tls_protocol_mismatch',
        'VERSION_TOO_LOW':'tls_protocol_mismatch',
        'VERSION_TOO_HIGH':'tls_protocol_mismatch',
        'NO_SHARED_CIPHER':'tls_protocol_mismatch',
        'NO_SUITABLE_SIGNATURE_ALGORITHM':'tls_protocol_mismatch',
        'BAD_RECORD_TYPE':'tls_protocol_mismatch',
        'DECRYPTION_FAILED_OR_BAD_RECORD_MAC':'tls_protocol_mismatch',
        'PACKET_LENGTH_TOO_LONG':'tls_protocol_mismatch',
        'LENGTH_TOO_SHORT':'tls_protocol_mismatch',
        'BAD_EXTENSION':'tls_protocol_mismatch',
        'TLSV1_ALERT_DECODE_ERROR':'tls_protocol_mismatch',
        'TLSV1_ALERT_ILLEGAL_PARAMETER':'tls_protocol_mismatch',
    }.get(getattr(exc,'reason',None),'tls_handshake_failed')

class SafeErrors:
    def handle_error(self,request,address): emit('connection',category='handler_error')

class DiagnosticHTTP(SafeErrors,p.MirrorHTTP):
    def __init__(self,address):
        super().__init__(address); self.RequestHandlerClass=DiagnosticHandler

class DiagnosticTLS(SafeErrors,p.MirrorTLS):
    def __init__(self,address,tls):
        super().__init__(address,tls); self.RequestHandlerClass=DiagnosticHandler
    def process_request_thread(self,request,address):
        try:
            request.settimeout(30)
            wrapped=self.tls.current().wrap_socket(request,server_side=True)
        except (OSError,ssl.SSLError) as exc:
            emit('connection',category=tls_failure_category(exc),stage='tls_handshake',peer_timeout=isinstance(exc,TimeoutError)); self.shutdown_request(request); return
        server.ThreadingHTTPServer.process_request_thread(self,wrapped,address)

if __name__ == '__main__':
    raise SystemExit('Diagnostics run through the supervised hosting worker.')
