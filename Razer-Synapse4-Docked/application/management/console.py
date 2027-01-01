"""Container console: status, integrity, configuration, recovery and optional services."""
import getpass, hashlib, json, os, re, subprocess, sys, warnings
from pathlib import Path
from management_display import DISPLAY_COMMANDS, render
import service
import vault
import bypass
import usage
import retry_state

CONFIG_KEYS=('MIRROR_RECOVERY_MODE','MIRROR_FEEDBACK_ENABLED','MIRROR_DIAGNOSTICS_ENABLED','MIRROR_AUTO_ACTIVATE','MIRROR_MAINTENANCE_DELAY','MIRROR_MAINTENANCE_INTERVAL','MIRROR_RETRY_INTERVAL')

def coverage(path=Path('/control/coverage.json')):
    if not path.exists(): return {'state':'not_started'}
    state=json.loads(path.read_text()); total=state['universe_count']; remaining=state['remaining']
    if type(total) is not int or type(remaining) is not int or not 0<=remaining<=total: raise ValueError('invalid coverage counts')
    return {'sweep':state['sweep'],'eligible':total,'attempted':total-remaining,'remaining':remaining,'attempted_percent':round(100*(total-remaining)/total,2) if total else 0,'remaining_percent':round(100*remaining/total,2) if total else 0,'batch_attempts':state['batch_attempts'],'note':'Attempted upstream checks, not local integrity or successful digest matches.'}

def coverage_list():
    import graph_discovery as g
    import orchestrator as o
    inv=g.Inventory();known=set(inv.index);seeds=g.seed_urls(known)
    universe=seeds+sorted(u for u in known-set(seeds) if g.allowed(u,known) and g.text_url(u))
    state=o.saved(Path('/control/coverage.json'),{'schema':1,'sweep':1,'attempted':[]})
    settings={'MIRROR_REVIEW_SCOPE':state.get('review_scope','full'),'MIRROR_INITIAL_ACQUISITION':'1' if state.get('initial_review') else '0'}
    old={key:os.environ.get(key) for key in settings}
    os.environ.update(settings)
    try:universe=usage.select(universe)
    finally:
        for key,value in old.items():
            if value is None:os.environ.pop(key,None)
            else:os.environ[key]=value
    done=set(state['attempted']);pending=[u for u in universe if u not in done]
    if not inv.stable():raise RuntimeError('inventory changed; retry when maintenance idle')
    return {'sweep':state['sweep'],'eligible':len(universe),'remaining':len(pending),'urls':pending,'note':'Read-only current catalog snapshot; may change during maintenance.'}

def report(action):
    if action=='status':
        rc=service.health()
        try: upstream=coverage()
        except (OSError,ValueError,TypeError,KeyError): upstream={'state':'unavailable'}
        try:resource_usage=usage.status()
        except (OSError,ValueError,TypeError,KeyError):resource_usage=None
        return rc,{**service.status_report(),'health':'Healthy' if rc==0 else 'Not ready','coverage':upstream,'feedback_enabled':vault.intake_enabled(),'axon_online':bypass.axon_enabled(),'resource_usage':resource_usage}
    if action=='config':
        prefs=usage.read_settings()
        return 0,{'MAINTENANCE_SCOPE':prefs['scope'],'RECOVERY_ACQUISITION':prefs['acquisition'],**{k:os.environ.get(k,'(default)') for k in CONFIG_KEYS},'MIRROR_FEEDBACK_ENABLED':'1' if vault.intake_enabled() else '0','MIRROR_PORTAL_PORT':str(vault.published_port()),'AXON_ONLINE':'1' if bypass.axon_enabled() else '0'}
    if action=='verify':
        from tools import device_preserve
        row=service.integrity_report()
        try:
            row['device_archive']=device_preserve.check()
        except (OSError,ValueError,KeyError,TypeError):
            row['device_archive']={'error':'Incomplete or invalid archive. Check the discovery volume.'}
            return 1,row
        from tools import device_guides
        try:
            _, counts=device_guides.inventory(verify=True)
            row['guides']={'verified':counts['objects'], 'object bytes':counts['bytes'], 'original URLs':counts['urls']}
            files=list(device_guides.files.inventory(verify=True))
            if files:
                row['downloads']={'verified':len(files), 'object bytes':sum(f[2] for f in files), 'original URLs':len(files)}
        except device_guides.ERRORS:
            row['guides']={'error':'Invalid saved download or unreadable PDF. Check the discovery volume.'}
            return 1,row
        return 0,row
    if action=='dashboard':return 0,{'configured':vault.configured(),'encrypted':vault.inspect_reports()}
    raise ValueError('unknown report')

def print_help():
    rows = (
        ('razer status','View application status'),
        ('razer maintenance','Queue maintenance manually'),
        ('razer verify','Verify preserved resources'),
        ('razer config','View application settings'),
        ('razer ca','Retrieve public CA certificate'),
        ('razer ca reset','Replace CA and TLS certificates'),
        ('razer url','Show HOSTS entries, DNS lists and service URLs'),
        ('  razer url <Docker_IP>','Generate ready-to-copy HOSTS mappings'),
        ('  ./razerctl url <Host_IP>','Same command from the Docker host'),
        ('razer settings','HOSTS, certificates, Pi-hole and AdGuard downloads'),
        ('razer axon enable','Online'),
        ('razer axon disable','Offline'),
        ('razer dashboard password','Create or Change Password'),
    )
    print('Razer Synapse 4 Offline — Docker v0.20\n\nCommands:')
    for label, description in rows:
        print(f'  {label:<30}  {description}')
    return 0


def ca_info(path=Path('/tls/ca.crt')):
    if path.is_symlink():raise ValueError('unsafe CA path')
    with path.open('rb') as f:body=f.read(65537)
    if len(body)>65536 or not re.fullmatch(rb'-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----\r?\n?',body):
        raise ValueError('invalid public CA PEM')
    result=subprocess.run(['openssl','x509','-noout','-subject','-issuer','-dates','-fingerprint','-sha256','-ext','basicConstraints'],input=body,capture_output=True,timeout=10,check=True)
    details=result.stdout.decode('ascii')
    if 'CA:TRUE' not in details:raise ValueError('certificate is not a CA')
    return body,details


def public_ca(path=Path('/tls/ca.crt')):
    try:
        body,details=ca_info(path)
    except (OSError,ValueError,subprocess.SubprocessError):
        print('ERROR: Public CA unavailable or invalid. Check application readiness.',file=sys.stderr);return 1
    print('Razer_CA.crt — copy only the PEM block below into a file with this name.\n')
    print(body.decode('ascii'),end='' if body.endswith(b'\n') else '\n')
    print('\n'+details.rstrip())
    print('PEM file SHA-256: '+hashlib.sha256(body).hexdigest())
    print('Verify the certificate fingerprint through a trusted administrator channel before importing.')
    print('Windows (elevated PowerShell): Import-Certificate -FilePath .\\Razer_CA.crt -CertStoreLocation Cert:\\LocalMachine\\Root')
    print('Run razer url for HOSTS entries, DNS blocklists and whitelists.')
    return 0

def public_urls(ip=None):
    """Read-only client HOSTS template and fixed local service URLs."""
    import dns_lists as d
    bridge=os.getenv('MIRROR_BRIDGE_IP')
    lan=os.getenv('MIRROR_LAN_IP')
    if ip is None:ip=lan or bridge or os.getenv('MIRROR_BIND_IP') or None
    if ip is not None and not d.ipv4_host(ip):
        print('ERROR: Use razer url or razer url <Docker_IP> (literal IPv4 only).',file=sys.stderr)
        return 2
    direct = 'http://' + ip if ip is not None else None
    print('Razer Synapse 4 Offline — Docker v0.20 | URL')
    if ip is None:
        print('For complete HOSTS mappings and IPv4 URLs: razer url <Docker_IP>')
        print('Host command: ./razerctl url <Host_IP>')
        print('Both arguments use the reachable Docker host IPv4, not the container bridge IP.')
    else:
        label='Macvlan LAN IPv4' if ip==lan else 'Routed Docker IPv4' if ip==bridge else 'Selected Docker host IPv4 (display only)'
        print(label+': '+ip)
        if ip==lan:print('Clients on the same LAN can use local DNS without individual static routes.')
        if ip==bridge:print('Clients need a route to this Docker IP through the Linux host.')
    print('Docker serves HTTP/HTTPS resources; it is not a DNS server.')
    print("Keep Docker's upstream public DNS independent from client redirects.")
    print('HOSTS and DNS filtering do not provide network isolation.')
    def links(*paths):
        for base in (d.BASE,direct):
            if base is None:
                continue
            if base == direct:
                print()
            for path in paths:
                print('  '+base+path)
    print('\nWINDOWS HOSTS — HOSTNAMES ONLY' if ip is None else '\nWINDOWS HOSTS')
    print(d.redirect_template(ip),end='')
    print('Refresh Windows DNS with ipconfig /flushdns')
    print('\nQuick-copy Windows HOSTS template (hostnames only):')
    links(d.REDIRECT_PATH)
    print('\nOPTIONAL DNS LISTS — PI-HOLE AND ADGUARD HOME')
    print('DNS filtering does not perform hostname redirection.')
    print('Pi-hole (v6+):')
    links('/blocklist/razer-pihole.txt','/whitelist/razer-pihole.txt')
    print('\nAdGuard Home:')
    links('/blocklist/razer-adguard.txt','/whitelist/razer-adguard.txt')
    print('\nDATA FARM — LIVE LOCAL DASHBOARD')
    print('  https://'+d.LOCAL_HOST+'/')
    print('  '+d.BASE+'/')
    if ip:print('  http://'+ip+'/')
    print('Resolve '+d.LOCAL_HOST+' to '+(ip or 'the reachable server IPv4')+' and use this hostname for HTTPS.')
    print('For exact Pi-hole or AdGuard Home records on the Docker host, run ./razerctl dns'+(' '+ip if ip else ' <LAN_IP>'))
    return 0

def ca_reset_settings():
    root=vault.feedback.root();folder=root/'.vault';path=folder/'settings.json'
    if root.is_symlink() or folder.is_symlink():raise OSError('unsafe vault directory')
    try:path.lstat()
    except FileNotFoundError:return None
    return vault.settings()

def ca_reset_ready():
    return (service.health()==0 and not service.REQUEST.exists() and
            (service.read_state(service.STATE).get('mode')=='offline' or
             service.read_state(service.MAINTENANCE).get('state')=='idle'))

def reset_ca():
    """Interactive accident protection, not a boundary against Docker administrators."""
    from operation import Busy
    import external_tls
    if not sys.stdin.isatty():
        print('ERROR: CA reset requires an interactive terminal.',file=sys.stderr);return 1
    try:
        if not ca_reset_ready():
            print('ERROR: Application must be healthy with maintenance idle or disabled and not queued.',file=sys.stderr);return 1
        settings=ca_reset_settings()
        if settings is not None:
            with warnings.catch_warnings():
                warnings.simplefilter('error',getpass.GetPassWarning)
                password=getpass.getpass('Current Data Farm password: ')
            try:authorized=vault.authenticate(password,settings)
            finally:del password
            if not authorized:
                print('ERROR: Incorrect Data Farm password. CA unchanged.',file=sys.stderr);return 1
        print('WARNING: This replaces the trusted CA and both HTTPS certificates.')
        print('Existing clients must trust the new CA.')
        print('The Data Farm password, settings and encrypted archives will be preserved.')
        if input('Type RESET to proceed: ')!='RESET':
            print('CA reset canceled. Confirmation requires uppercase RESET.');return 1
        # Recheck the verifier under the archive lock after interactive confirmation.
        with vault.locked():
            if ca_reset_settings()!=settings or not ca_reset_ready():
                print('ERROR: Vault configuration or maintenance state changed. Retry.',file=sys.stderr);return 1
            external_tls.reset_ca(Path('/ca'),Path('/tls'))
    except (KeyboardInterrupt,EOFError):
        print('CA reset interrupted. If publication started, restart to complete the authorized reset.',file=sys.stderr);return 1
    except Busy:
        print('ERROR: Certificate operation busy. Retry when idle.',file=sys.stderr);return 1
    except (OSError,ValueError,TypeError,KeyError,AttributeError,RuntimeError,subprocess.SubprocessError,getpass.GetPassWarning):
        print('ERROR: CA reset refused or interrupted. Check configuration and readiness; an authorized pending reset completes on restart.',file=sys.stderr);return 1
    print('PASS: CA reset completed. Run razer ca to retrieve the new public certificate.')
    print('Verify the new fingerprint and replace only the old mirror CA trust on authorized clients.')
    print('Completely close and reopen your browser before reconnecting.')
    print('Allow TLS reload (hosting 10s, dashboard 60s), or restart from Portainer when idle and not queued.')
    return 0

def driver_report():
    """Compare only independent, conflict-free declarations for the same device."""
    import recovery
    catalog=recovery.TypedCatalog()
    snapshot=recovery.scoped_inventory(catalog)
    failed={row['source']:row for row in snapshot['failed']}
    missing=set(snapshot['missing'])
    def driver(url):
        return re.fullmatch(r'https://app-assets\.razer\.com/files/synapse/devices/[0-9]+/[\w./-]+\.(?:exe|msi)',url,re.I)
    targets=sorted(url for url in snapshot['scoped'] if driver(url))
    print('Missing device installers in scope:',len(targets))
    for target in targets:
        model=usage.model_id(target)
        row=failed.get(target,{})
        print('Device',model,'|',row.get('state','unattempted'),'|',row.get('outcome','none'),'|',target)
        if row.get('outcome')=='upstream_403':
            print('  Upstream denied the file. A changed vendor declaration can start another attempt.')
        others=sorted(url for url in catalog.rows if url!=target and driver(url) and
                      usage.model_id(url)==model and catalog.eligible(url) is not None)
        if not others:print('  No other installer declared for this model in the local catalog.')
        for url in others:
            print('  Same model |','missing' if url in missing else 'indexed','|',url)
    return 0


def main(argv=None):
    args=list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] in ('help','-h','--help'):
        if len(args)>1 and args[1:]!=['--all']:
            raise SystemExit('Usage: razer help [--all]')
        return print_help()
    if args[:1]==['settings']:
        from tools import portal_settings
        return portal_settings.command(args[1:])
    if args[:1]==['firmware']:
        if args[1:2]==['scope']:
            print('Scope applies to recovery. Use razer recovery scope requested or razer recovery scope full.',file=sys.stderr)
            return 2
        from tools import device_firmware
        return device_firmware.main(args[1:])
    if args[:1]==['devices']:
        from tools import device_inventory
        return device_inventory.main(args[1:], local=True)
    if args[:1]==['axon']:return bypass.axon_command(args[1:])
    if args==['ca','reset']:return reset_ca()
    if args==['dashboard','password']:
        return vault.prompt_password()
    if args[:1]==['vault'] and args[1:] in (['enable'],['disable']):
        try:
            enabled=args[1]=='enable';vault.update_preferences(intake=enabled)
            print('Feedback intake '+('enabled' if enabled else 'disabled')+'. Existing archives retained. No restart required; in-flight submissions may finish.')
            return 0
        except (OSError,ValueError,TypeError,KeyError) as exc:
            print('ERROR: '+str(exc),file=sys.stderr);return 1
    if len(args)==1 and args[0] in DISPLAY_COMMANDS:
        if args==['dashboard']:print('Synapse 4 Offline Data Farm · https://razer.home.arpa/')
        rc,row=report(args[0])
        try:print(render(args[0],row))
        except (ValueError,KeyError,TypeError,AttributeError):
            print('ERROR: unable to format management report',file=sys.stderr);return rc or 1
        if args==['dashboard'] and not rc:
            print('\n  razer dashboard password       Create or Change Password')
            configured=row.get('configured')
            print('\nFeedback intake: '+('Enabled' if vault.intake_enabled() else 'Disabled'))
            if configured:
                print('  razer vault enable              Enable feedback reception')
                print('  razer vault disable             Disable feedback reception')
                print('Use the trusted local CA. Local DNS must resolve razer.home.arpa to the current Docker host.')
                print('Use DHCP-aware local DNS to follow address changes; no IP is stored by the vault.')
        return rc
    if args==['recovery','reconcile']:
        from tools import recovery_review
        return recovery_review.reconcile()
    if args==['recovery','recheck-svg']:
        from tools import recovery_review
        return recovery_review.recheck()
    if args in (['recovery','review'],['recovery','inspect-svg']):
        from tools import recovery_review
        return recovery_review.run(inspect=args[1]=='inspect-svg')
    if args[:1]==['recovery']:
        if args==['recovery']:
            import recovery
            row=usage.status(); tally=recovery.catalog_report(recovery.TypedCatalog())
            print('Razer Synapse 4 Offline — Docker v0.20 | RECOVERY')
            print('Maintenance scope          : '+row['scope'].capitalize())
            print('Initial acquisition        : '+('Complete (attempted sweep)' if row['initial_recovery']['complete'] else row['acquisition'].capitalize()))
            print('Last recovery stop         : '+row['initial_recovery']['stop'])
            print('Requested public resources : '+str(row['requested_resources']))
            print('Requested pending resources: '+str(row['pending_resources']))
            print('Deferred unused failures   : '+str(tally['deferred']))
            print('Requested failures         : '+str(tally['requested_failures']))
            print(f'Suspended at {retry_state.LIMIT} failures    : '+str(tally['suspended']))
            print('SVG rechecks pending       : '+str(tally['svg_recheck']))
            print('Active device models       : '+(', '.join(row['active_models']) or 'None learned'))
            print('Declared candidates        : '+str(tally['declared']))
            print('Missing in current scope   : '+str(tally['in_scope_missing']))
            print('Missing outside scope      : '+str(tally['outside_scope_missing']))
            print('Eligible missing (total)   : '+str(tally['eligible_missing']))
            import unresolved
            try: print('Observed unresolved groups : '+str(len(unresolved.rows())))
            except (OSError,ValueError,unresolved.sqlite3.Error): print('Observed unresolved groups : Unavailable')
            print('Historical source-map misses: '+str(tally.get('historical_source_map',0)))
            used=recovery.object_storage_bytes()
            ceiling=recovery.MAX_STORE
            print(f'Object storage used        : {used/1024**2:,.2f} MiB ({used:,} bytes; {100*used/ceiling:.2f}%)')
            print('Storage ceiling            : '+str(ceiling//1024**3)+' GiB (fixed)')
            return 0
        if args==['recovery','unresolved']:
            import unresolved
            try: rows=unresolved.rows()
            except (OSError,ValueError,unresolved.sqlite3.Error):
                print('ERROR: Unable to read unresolved observation history.',file=sys.stderr);return 1
            print(f'Observed unresolved groups: {len(rows)} (history since this update; max {unresolved.LIMIT})')
            print('Local HTTP misses and worker decisions are separate observations; not retry attempts or proof of upstream failure.')
            for row in rows:
                print(f"{row['reason']} | {row['query_kind']} | count={row['count']} | first={row['first_seen']} | last={row['last_seen']} | {row['target']}")
            return 0
        if args in (['recovery','audit'],['recovery','audit','upstream']):
            import compatibility_audit
            try:
                if args[-1]=='upstream' and service.settings()[0]=='offline':
                    print('ERROR: Original-server audit is unavailable in offline mode.',file=sys.stderr);return 2
                print(json.dumps(compatibility_audit.run(args[-1]=='upstream'),indent=2))
            except (OSError,ValueError,TypeError,KeyError):
                print('ERROR: Unable to inspect verified local inventory.',file=sys.stderr);return 1
            return 0
        if args==['recovery','drivers']:return driver_report()
        if args==['recovery','list']:
            for row in usage.rows():print(row['last_seen_day']+' | verified | '+row['source'])
            for row in usage.pending():print(row['last_seen_day']+' | pending | '+row['source'])
            return 0
        if args in (['recovery','missing'],['recovery','deferred']):
            import datetime
            import recovery
            snapshot=recovery.scoped_inventory(recovery.TypedCatalog())
            scoped=set(snapshot['scoped'])
            failed={r['source']:r for r in snapshot['failed']}
            def attempt_stamp(row):
                last=row.get('last_attempt',0)
                return datetime.datetime.fromtimestamp(last,datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC') if last else 'not recorded'
            if args[-1]=='missing':
                print(f"Missing in current scope ({snapshot['scope']}): {len(scoped)}")
                for url in snapshot['scoped']:
                    row=failed.get(url,{})
                    stamp=attempt_stamp(row)
                    purpose=' | purpose=historical source map (diagnostic)' if url==recovery.a.ALISHA_MAP else ''
                    print(f"{row.get('state','unattempted')} | {row.get('failures',0)}/{retry_state.LIMIT} | {row.get('outcome','none')} | {row.get('detail','none')} | last attempt={stamp} | {url}{purpose}")
            else:
                # Retain the deferred view; identify scope membership separately
                # for suspended and recheck rows, including full-scope operation.
                for row in snapshot['failed']:
                    if row['state'] in ('deferred','suspended','recheck'):
                        membership='in scope' if row['source'] in scoped else 'outside scope'
                        purpose=' | purpose=historical source map (diagnostic)' if row.get('purpose')=='historical_source_map' else ''
                        print(f"{row['state']} | {row['failures']}/{retry_state.LIMIT} | {row['detail']} | {membership} | outcome={row['outcome']} | last attempt={attempt_stamp(row)} | {row['source']}{purpose}")
            return 0
        if len(args)==3 and args[1]=='scope' and args[2] in ('requested','full'):
            usage.configure(scope=args[2])
        elif args==['recovery','pause']:usage.configure(acquisition='paused')
        elif args==['recovery','resume']:
            usage.configure(acquisition='automatic')
            if not usage.sweep()['complete'] and service.settings()[0]!='offline':service.request_maintenance()
        else:
            print('ERROR: use razer recovery review or see docs/Management.md.',file=sys.stderr);return 2
        print('Recovery preferences saved. Existing resources are retained; changes apply to subsequent work.')
        return 0
    if args==['ca']:return public_ca()
    if args and args[0]=='url' and len(args)<=2:return public_urls(args[1] if len(args)==2 else None)
    if args==['maintenance']:return service.request_maintenance()
    if args==['coverage-list']:print(json.dumps(coverage_list(),indent=2));return 0
    if args==['catalog']:
        import recovery
        print(json.dumps(recovery.catalog_report(recovery.TypedCatalog()),indent=2));return 0
    print('ERROR: Invalid project command. Run razer help.',file=sys.stderr)
    raise SystemExit(2)
if __name__=='__main__':raise SystemExit(main())
