"""On-demand aggregate summaries of operational logs and structured evidence.

HTTP misses retain the exact bundled public-path rule. Recovery records may
include independently discovered public paths, subject to privacy filtering.
No query values, headers, bodies or arbitrary error text are copied. Imported
logs establish observed attribution, not independent declaration provenance.
Operational and detailed counts are separate; never add overlapping snapshots.
"""
import argparse, collections, json, re
from pathlib import Path
from log_display import diagnostic_row, docker_timestamp, logging_error, parse_time, TLS_LABELS, KINESIS_BLOCK_LABEL, TELEMETRY_LABELS, VAULT_ACCESS_EVENTS
import diagnostics as d
import bypass

CATEGORIES = {'online_guide','guide_unavailable','host_rejected','host_sni_mismatch','account_credentials','account_identifier','device_identifier','invalid_target','post_disabled','cors_policy','forbidden_other','unresolved_resource','upstream_404_confirmed','upstream_410_confirmed','integrity_or_availability','recovery_pending','range_rejected','bad_request','method_rejected','served','no_http_response','other_status','tls_peer_unknown_ca','tls_peer_bad_certificate','tls_peer_handshake_alert','diagnostic_host_blocked','diagnostic_host_tls_accepted','tls_sni_or_callback','tls_peer_eof','tls_plain_http','tls_protocol_mismatch','tls_handshake_failed','handler_error','diagnostics_enabled','classification_failed'}
# The download host had local HTTP history in earlier releases.
REPORT_NAMES = d.p.TLS_NAMES
RELAY_LABELS = {'[BYPASS]','[ENCRYPT]','[ONLINE]'}
COMPONENTS = set("ACQUISITION|API|API ROOT|APP LAUNCHER|APPLICATION|ASSET INDEX|CATALOG|CERTIFICATES|COMPATIBILITY|COVERAGE|DEVICE RESOURCE|DIAGNOSTICS|DISCOVERY|GUEST|HOSTING|INSTALLATION|INTEGRITY|MAINTENANCE|MANIFEST|METADATA|PACKAGE|PROFILE MENU|RECOVERY|RELEASE NOTES|RELEASE PATCH NOTE|RESEARCH|RESOURCE QUEUES|SCHEDULER|STAGING|STATIC|SUPERVISOR|UI RESOURCE|VISUAL|DASHBOARD|VAULT|FEEDBACK|HTTP|HTTPS|CONNECTION|TLS|LOGGING".split('|'))
CATEGORIES.update(d.feedback.OUTCOMES.values())
LABELS = {c.replace('_',' '): c for c in CATEGORIES}
LABELS.update({label: category for category,label in TLS_LABELS.items()})
# Retain support for earlier v0.20 console records.
LABELS['Local diagnostic TLS accepted']='diagnostic_host_tls_accepted'
LABELS['Online']='online_guide'
LABELS[KINESIS_BLOCK_LABEL]='diagnostic_host_blocked'
LABELS.update({label:'diagnostic_host_blocked' for label in TELEMETRY_LABELS.values()})
VAULT_EVENT_KEYS = {label:key for key,label in VAULT_ACCESS_EVENTS.items()}
HEADER = re.compile(r'^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}(?:\.\d{1,6})?) UTC \| (INFO|WARNING|ERROR|DEBUG|CRITICAL) \| (\[(?:BYPASS|ENCRYPT|ONLINE)\]|[A-Z0-9 -]{1,40}) \| (.*)$')
HTTP = re.compile(r'(GET|HEAD|OPTIONS|POST|PUT|PATCH|DELETE|OTHER) (NO RESPONSE|[1-5][0-9]{2})')
INTEGRITY = re.compile(r'files=(\d+) \| invalid=(\d+) \| verified recovery=(\d+) \| failed recovery=(\d+) \| orphan objects=(\d+)')

class Operational:
    def __init__(self):
        self.totals=collections.Counter(); self.levels=collections.Counter(); self.components=collections.Counter()
        self.http=collections.Counter(); self.transport=collections.Counter(); self.categories=collections.Counter(); self.connections=collections.Counter(); self.hosts=collections.Counter(); self.events=collections.Counter(); self.latest_integrity=None; self.integrity_stamp=None; self.first=None; self.last=None
        self.missing=collections.Counter(); self.recovery_targets=collections.Counter(); self.bypass=collections.Counter(); self.legacy_public_recovery=collections.Counter(); self.tls_hosts=collections.Counter()
    def consume(self, match):
        stamp,level,component,body=match.groups()
        if parse_time(stamp.replace(' ','T')+'+00:00') is None: return False
        self.first=stamp if self.first is None else min(self.first,stamp); self.last=stamp if self.last is None else max(self.last,stamp)
        self.totals['records']+=1; self.levels[level]+=1; self.components[component if component in COMPONENTS or component in RELAY_LABELS else 'OTHER']+=1
        fields=body.split(' | ')
        if component in ('HTTP','HTTPS'):
            m=HTTP.fullmatch('OTHER NO RESPONSE' if fields[0]=='NO HTTP RESPONSE' else fields[0]); sizes=[re.fullmatch(r'(\d{1,18}) bytes',x) for x in fields[2:]]
            sizes=[x for x in sizes if x]
            if not m or len(fields)<3 or len(sizes)!=1:
                self.totals['unparsed_http_records']+=1; return True
            method,status=m.groups()
            host=fields[1].split('/',1)[0]
            category=next((LABELS[x] for x in fields[2:] if x in LABELS),'served' if status in ('200','206','304') else 'unspecified')
            if status=='NO RESPONSE' and host in TELEMETRY_LABELS:
                category='no_http_response'
            count=1
            if category=='diagnostic_host_blocked' and host in TELEMETRY_LABELS and status=='403' and int(sizes[0][1])==0:
                repeat=next((re.fullmatch(r'Additional (?:Block Request|Blocked Requests)=(\d{1,12})',f,re.I) for f in fields[2:] if f.lower().startswith(('additional block request=','additional blocked requests='))),None)
                if repeat and int(repeat[1])>0: count=int(repeat[1])
            self.http[f'{method} {status}']+=count; self.transport[component]+=count
            self.totals['http_records']+=count; self.totals['reported_body_bytes']+=int(sizes[0][1])
            if 'transfer incomplete' in fields[2:]: self.totals['incomplete_body_writes']+=1
            if 'transfer unconfirmed' in fields[2:]: self.totals['unconfirmed_body_writes']+=1
            self.hosts[host if host in REPORT_NAMES else 'unknown']+=count
            self.categories[category]+=count
            if status in ('404','410') or status=='503' and category=='recovery_pending':
                # Displayed base path, not an exact query or reconstructed URL.
                # Do not infer a path from a redacted or unknown target.
                target=d.declared_log_target(fields[1].partition('?')[0])
                self.totals['unresolved_response_records']+=1
                if target: self.missing[(target,status,method)]+=1
                else: self.totals['unattributed_unresolved_responses']+=1
        elif component=='RECOVERY':
            self.totals['recovery_log_records']+=1
            candidates=[x[9:] for x in fields[1:] if x.startswith('resource=')]
            target=d.recovery_log_target(candidates[0]) if len(candidates)==1 else None
            if target:
                # Result remains a fixed label; no arbitrary imported text.
                result=fields[0] if re.fullmatch(r'UPSTREAM [1-5][0-9]{2}|RECOVERED|AVAILABLE|ALREADY INDEXED|COOLDOWN|BUDGET|INTEGRITY FAILED|RECOVERY FAILED',fields[0]) else 'OTHER'
                self.recovery_targets[(target,result)]+=1
            else: self.totals['unattributed_recovery_records']+=1
        elif component in ('CONNECTION','TLS'):
            category=LABELS.get(fields[0],'other')
            count=1
            host=fields[1] if len(fields)>1 else None
            if (category=='tls_sni_or_callback' and host in bypass.AXON_HOSTS
                    or category=='diagnostic_host_tls_accepted' and host in TELEMETRY_LABELS
                    or category=='tls_peer_eof' and (host in REPORT_NAMES or
                        isinstance(host,str) and host.lower().startswith('additional occurrences='))):
                repeat=next((re.fullmatch(r'Additional Occurrences=(\d{1,12})',f,re.I) for f in fields[1:] if f.lower().startswith('additional occurrences=')),None)
                if repeat and int(repeat[1])>0: count=int(repeat[1])
            self.connections[category]+=count
            if host in bypass.AXON_HOSTS and category=='tls_sni_or_callback': self.tls_hosts[host]+=count
        elif component in RELAY_LABELS:
            # A connected/closed stream is not a confirmed HTTP transaction.
            if len(fields)>=3 and fields[0] in ('online','connection','transfer','public'):
                kind=fields[0]; host=fields[1].removeprefix('host='); result=fields[2].removeprefix('result=')
                if component=='[ONLINE]' and host not in bypass.ONLINE_HOSTS:return True
                explicit=component=='[ENCRYPT]' and host==bypass.PROXY_HOST and 'route=explicit-proxy' in fields
                if component=='[ENCRYPT]' and host not in bypass.TUNNEL_HOSTS and not explicit:return True
                if kind=='connection':kind='online'
                if kind=='public' and component=='[BYPASS]' and host in bypass.EVENT_HOSTS and result in bypass.RECOVERY_OUTCOMES:
                    self.legacy_public_recovery[(kind,host,result)]+=1
                elif (explicit or host in bypass.TUNNEL_HOSTS) and (kind=='transfer' and result=='progress' or
                       kind=='online' and result in ('connected','closed','unavailable','timeout','idle_timeout','session_timeout','io_timeout','io_error','capacity_limit')):
                    self.bypass[(kind,host,result)]+=1
        elif component=='INTEGRITY':
            m=INTEGRITY.fullmatch(body)
            if m and all(len(x)<=18 for x in m.groups()) and (self.integrity_stamp is None or stamp>=self.integrity_stamp):
                self.latest_integrity=dict(zip(('files','invalid','verified_recovery','failed_recovery','orphan_objects'),map(int,m.groups()))); self.integrity_stamp=stamp
        elif component=='SUPERVISOR':
            if body=='READY | Unified hosting and workers started': self.events['supervisor_ready']+=1
            for worker in ('Renewal','Recovery','Hosting','Maintenance','Vault'):
                if body==worker+' worker started': self.events[worker.lower()+'_worker_started']+=1
        elif component=='HOSTING' and body in ('HTTP and HTTPS ready | Detailed diagnostics disabled','HTTP and HTTPS ready | Detailed diagnostics enabled'):
            self.events['hosting_ready']+=1; self.events['detailed_diagnostics_'+fields[-1].rsplit(' ',1)[-1]]+=1
        elif component=='CERTIFICATES' and body in ('External certificate reused','External certificate issued'):
            self.events['certificate_'+body.rsplit(' ',1)[-1]]+=1
        elif component in ('DASHBOARD','VAULT') and level=='INFO' and body in VAULT_EVENT_KEYS:
            self.events[VAULT_EVENT_KEYS[body]]+=1
        elif component=='MAINTENANCE':
            if body.startswith('PASS FINISHED | '): self.events['maintenance_pass_finished']+=1
            elif body.startswith('Manual maintenance started'): self.events['manual_maintenance_started']+=1
        elif component=='DIAGNOSTICS':
            if body=='Privacy-filtered request logging ready': self.events['diagnostics_ready']+=1
            elif level=='ERROR': self.totals['diagnostic_errors']+=1
        elif component=='LOGGING' and level=='ERROR': self.totals['logging_errors']+=1
        return True
    def report(self):
        return {'first_observed_utc':self.first+' UTC' if self.first else None,'last_observed_utc':self.last+' UTC' if self.last else None,'totals':dict(self.totals),'levels':dict(self.levels),'components':dict(self.components),'http_counts':dict(self.http),'transport':dict(self.transport),'http_categories':dict(self.categories),'http_hosts':dict(self.hosts),'connection_categories':dict(self.connections),'axon_tls_rejections_by_host':dict(self.tls_hosts),'bypass_transport_records':[dict(kind=k,host=h,result=r,count=n,channel='Secure') for (k,h,r),n in self.bypass.most_common()],'legacy_public_recovery_records':[dict(kind=k,host=h,result=r,count=n) for (k,h,r),n in self.legacy_public_recovery.most_common()],'events':dict(self.events),'latest_integrity':self.latest_integrity,'latest_integrity_utc':self.integrity_stamp+' UTC' if self.integrity_stamp else None,'unresolved_public_base_count':len({target for target,_,_ in self.missing}),'unresolved_public_bases':[dict(target=t,status=int(s),method=m,count=n) for (t,s,m),n in self.missing.most_common()],'recovery_public_targets':[dict(target=t,result=r,count=n) for (t,r),n in self.recovery_targets.most_common()],'limitations':'Observed console messages only; no reconstructed credential flags, exact query shapes, or unlogged detail. HTTP miss attribution uses exact bundled public base paths; recovery attribution also accepts privacy-filtered discovered public paths emitted by the worker. Imported logs are observations, not proof of declaration provenance. Protected paths are counted without attribution. HTTP and connection categories count occurrences (including grouped repeats); record and level totals count displayed lines. Secure counts transport records. Historical public recovery consultations are counted separately and may duplicate worker outcomes. Counts do not establish unique full URLs. Not a live health or integrity audit.'}

def _require(condition):
    if not condition: raise ValueError("invalid structured diagnostic record")

def complete(path):
    counts=collections.Counter(); categories=collections.Counter(); resources=collections.Counter(); blocked=collections.Counter(); aliases=collections.Counter(); connections=collections.Counter(); totals=collections.Counter(); shapes=collections.Counter(); preflight=collections.Counter()
    malformed=0; groups=collections.Counter(); op=Operational(); cookies=collections.Counter(); handshakes=collections.Counter(); typed=collections.Counter(); nav=collections.Counter(); posts=collections.Counter(); structured=0; unparsed=0; log_errors=0
    with Path(path).open(encoding='utf-8',errors='replace') as stream:
      for line in stream:
        line=line.rstrip('\r\n'); _,line=docker_timestamp(line)
        if not line.strip():continue
        if logging_error(line):log_errors+=1;continue
        match=HEADER.fullmatch(line)
        if match and not match[4].startswith('DIAGNOSTIC | '):
            if not op.consume(match):unparsed+=1
            continue
        try:
            row=diagnostic_row(line); _require(isinstance(row,dict) and type(row['schema']) is int and row['schema']==1)
            event=row['event']; category=row.get('category'); _require(isinstance(category,str))
            _require(category in CATEGORIES)
            if event=='http':
                status=row['status']; method=row['method']; _require(status is None or type(status)==int and 100<=status<=599);_require(method in d.METHODS|{'OTHER'})
                host=row.get('host'); resource=row.get('public_path'); _require(host is None or host in REPORT_NAMES or host==d.dns_lists.LOCAL_HOST);_require(d.summary_public_path(row))
                alias=row['alias_declaration']; _require(alias in {'none','bundled_declared','dynamic_loaded_snapshot','unrecognized_query','classification_unavailable','catalog_declared'})
                size=row['body_bytes_written'];_require(type(size)==int and size>=0)
                flags=row['credential_headers'];_require(isinstance(flags,dict) and set(flags)=={'cookie','authorization','proxy_authorization'} and all(type(v)==bool for v in flags.values()))
                shape=row.get('query_shape','none'); _require(shape in {'none','segment_selector','cache_buster','workbox_revision','other','release_navigation','release_navigation_unrecognized','feedback_navigation','feedback_navigation_unrecognized'})
                matched=row.get('preflight_policy_match'); _require(matched is None or type(matched)==bool)
                if status is None and host in TELEMETRY_LABELS and category=='diagnostic_host_blocked':
                    category='no_http_response'
                shapes[shape]+=1
                if matched is not None: preflight[str(matched).lower()]+=1
                counts[f'{method} {status}']+=1;categories[category]+=1;aliases[alias]+=1;totals['http_records']+=1;totals['body_bytes_written']+=size
                if row.get('body_write_complete') is False:totals['incomplete_body_writes']+=1
                group=row.get('unresolved_group'); kind=row.get('resource_kind','other')
                if group is not None and isinstance(group,str) and re.fullmatch(r'[0-9a-f]{24}',group) and host in d.p.NAMES and isinstance(kind,str) and kind in {'.js','.json','.ico','.svg','.png','.jpg','.webm','.mp4','.map','.css','.html','.exe','.zip','.dll','.jws','.msi','.woff','.woff2','other'}:
                    groups[(host,group,kind,method,status)]+=1
                if resource:resources[(host,resource,method,status,category,alias)]+=1
                else:totals['unidentified_public_path']+=1
                if status==403:
                    for flag,value in flags.items():
                        if value:blocked[flag]+=1
                if flags['cookie']:
                    cookies[str(status) if status is not None else 'unknown']+=1
                    if row.get('local_cookie_ignored') is True:cookies['local_cookie_ignored']+=1
                if row.get('typed_asset_request') is True:typed[(resource or 'unknown',str(status))]+=1
                if shape in ('feedback_navigation','feedback_navigation_unrecognized'):nav[(shape,str(status))]+=1
                m=row.get('manifest_post')
                if isinstance(m,dict) and host in ('manifest.razerapi.com','manifest3.razerapi.com'):
                    media=m.get('media');length=m.get('length_class')
                    if media in ('application/json','application/x-www-form-urlencoded','application/octet-stream','other') and length in ('empty','bounded','unknown_or_large'):
                        posts[(host,media,length,str(status))]+=1
            elif event=='connection':
                host=row.get('host'); count=row.get('repeat_count',1)
                _require(type(count) is int and count>0)
                if 'repeat_count' in row:
                    _require(category=='tls_sni_or_callback' and host in bypass.AXON_HOSTS and row.get('stage')=='tls_handshake')
                connections[category]+=count
                if row.get('stage')=='tls_handshake':
                    handshakes[(category,host if isinstance(host,str) and host in REPORT_NAMES|bypass.AXON_HOSTS else 'unknown')]+=count
            elif event=='diagnostic_error':totals['diagnostic_errors']+=1
            elif event=='startup':totals['startup_events']+=1
            else:raise ValueError('event')
            structured+=1
        except (AssertionError,ValueError,TypeError,KeyError,AttributeError):malformed+=1
    result={'schema':1,'query_shapes':dict(shapes),'preflight_policy_match':dict(preflight),'counts':dict(counts),'categories':dict(categories),'connection_categories':dict(connections),'alias_declarations':dict(aliases),'blocked_credential_header_presence':dict(blocked),'totals':dict(totals),'malformed_records':malformed,'unresolved_groups':[dict(host=h,group=g,kind=k,method=m,status=s,count=n) for (h,g,k,m,s),n in groups.most_common(200)],'public_resources':[dict(host=h,path=p,method=m,status=s,category=c,alias_declaration=a,count=n) for (h,p,m,s,c,a),n in resources.most_common()]}
    result.update(cookie_requests=dict(cookies),tls_handshake_by_host=[dict(category=c,host=h,count=n) for (c,h),n in handshakes.items()],typed_assets=[dict(path=p,status=s,count=n) for (p,s),n in typed.items()],feedback_navigation=[dict(shape=p,status=s,count=n) for (p,s),n in nav.items()],manifest_post=[dict(host=h,media=m,length_class=l,status=s,count=n) for (h,m,l,s),n in posts.items()])
    result.update(operational=op.report(),structured_records=structured,unparsed_operational_records=unparsed,logging_errors=log_errors)
    return result

# Single aggregate summary for operational and structured evidence.
summarize=complete

def failed(result):
    op=result['operational']['totals']
    return bool(result['malformed_records'] or result['unparsed_operational_records'] or result['logging_errors'] or result['totals'].get('diagnostic_errors') or op.get('diagnostic_errors') or op.get('logging_errors') or op.get('unparsed_http_records'))

def main(argv=None):
    p=argparse.ArgumentParser(description='Summarize operational logs or structured diagnostic evidence without collecting more data')
    p.add_argument('log',type=Path)
    args=p.parse_args(argv); result=complete(args.log);print(json.dumps(result,indent=2));return int(failed(result))

if __name__=='__main__':raise SystemExit(main())
