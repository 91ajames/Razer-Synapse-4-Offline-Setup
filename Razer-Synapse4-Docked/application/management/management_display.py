"""Human-readable presentation of verified management reports."""
from log_display import parse_time

DISPLAY_COMMANDS=('status','config','verify','dashboard')

def utc(value):
    stamp=parse_time(value)
    return stamp.strftime('%Y-%m-%d %H:%M:%S UTC') if stamp else str(value or 'Not available')

def route_mode(axon):
    secure='account + Cortex + Alexa + Downloads'+(' + Axon' if axon else '')
    return f'Secure ({secure} + Avatar + Deals)'

def render(action,row):
    if not isinstance(row,dict): raise ValueError('Expected report object')
    rows=[]
    def add(label,value): rows.append((label,str(value)))
    def enabled(value): return {'0':'Disabled','1':'Enabled'}.get(value,str(value))
    def seconds(value): return f'{value:,} seconds ({value/3600:g} hours)' if type(value) in (float,int) else str(value)
    def flag(value): return 'Yes' if value is True else 'No' if value is False else str(value)
    if action=='status':
        sup, maintenance=row['supervisor'],row['maintenance']
        add('Application health',row.get('health','Healthy' if sup.get('ready') is True else 'Not ready'))
        add('Operating mode',route_mode(row.get('axon_online')) if sup.get('mode')=='bypass' else str(sup.get('mode','Unknown')).capitalize())
        offline=sup.get('mode')=='offline'
        add('Maintenance','Disabled (offline mode)' if offline else str(maintenance.get('state','Unknown')).capitalize())
        add('Queued',flag(row.get('queued')))
        history=maintenance.get('history',[])
        add('Successful recorded cycles',f"{sum(x.get('exit_code')==0 and x.get('result')=='pass_finished' for x in history)}/{len(history)}")
        if history:
            last=history[-1];add('Last recorded result',last.get('result'));add('Last finished',utc(last.get('finished')))
        upstream=row.get('coverage',{})
        if upstream.get('state')=='not_started':add('Upstream verification','Not started')
        elif upstream.get('state')=='unavailable' or not upstream:add('Upstream verification','Not available')
        else:add('Upstream verification (attempted)',f"{upstream['attempted']:,}/{upstream['eligible']:,} ({upstream['attempted_percent']:.2f}%)")
        if row.get('resource_usage'):
            u=row['resource_usage'];sweep=u['initial_recovery']
            add('Maintenance scope',u['scope'].capitalize())
            add('Requested public resources',f"{u['requested_resources']:,}")
            if 'pending_resources' in u:add('Requested pending resources',f"{u['pending_resources']:,}")
            if 'active_models' in u:add('Active device models',', '.join(u['active_models']) or 'None learned')
            add('Initial resource acquisition','Attempted sweep complete' if sweep['complete'] else u['acquisition'].capitalize())
            add('Last recovery stop',sweep['stop'])
        if 'axon_online' in row:add('Axon online content','Enabled' if row['axon_online'] else 'Disabled')
        if 'feedback_enabled' in row:add('Feedback intake', 'Enabled' if row['feedback_enabled'] else 'Disabled')
        if not offline:
            next_label='Full maintenance retry' if maintenance.get('full_failures') else 'Next maintenance'
            delay=maintenance.get('next_delay_seconds')
            due=maintenance.get('next_due_epoch')
            if maintenance.get('state')=='idle' and type(due) in (int,float):
                import time
                delay=max(0,round(due-time.time()))
            if maintenance.get('state')=='running':delay=None
            if type(delay) in (int,float):
                hours,minutes=divmod(max(0,int(delay))//60,60)
                add(next_label,f'{hours} h {minutes} min' if hours or minutes else 'Less than 1 min')
            else:add(next_label,'Not available')
            retry=maintenance.get('next_retry_epoch')
            if maintenance.get('state')=='idle' and type(retry) in (int,float) and 0 < retry < 253402300800:
                import time
                add('Next recovery retry',time.strftime('%Y-%m-%d %H:%M:%S UTC',time.gmtime(retry)))
            elif maintenance.get('state')=='running' and (maintenance.get('current') or {}).get('trigger')=='retry':
                add('Recovery retry','Running')
            else:add('Next recovery retry','No separate time recorded')
    elif action=='config':
        labels={'MAINTENANCE_SCOPE':'Maintenance scope','RECOVERY_ACQUISITION':'Initial acquisition','AXON_ONLINE':'Axon online content','MIRROR_RECOVERY_MODE':'Operating mode','MIRROR_FEEDBACK_ENABLED':'Feedback intake','MIRROR_PORTAL_PORT':'Dashboard HTTPS port',
                'MIRROR_DIAGNOSTICS_ENABLED':'Optional diagnostic file logging','MIRROR_AUTO_ACTIVATE':'Automatic activation',
                'MIRROR_MAINTENANCE_DELAY':'Initial maintenance delay','MIRROR_MAINTENANCE_INTERVAL':'Maintenance interval','MIRROR_RETRY_INTERVAL':'Retry interval'}
        for k,v in row.items():
            if k=='MIRROR_RECOVERY_MODE' and v=='bypass':v=route_mode(row.get('AXON_ONLINE')=='1')
            if k in ('AXON_ONLINE','MIRROR_FEEDBACK_ENABLED','MIRROR_DIAGNOSTICS_ENABLED','MIRROR_AUTO_ACTIVATE'):v=enabled(v)
            elif k.endswith(('_INTERVAL','_DELAY')) and str(v).isdigit():v=seconds(int(v))
            add(labels.get(k,k),v)
        add('Console diagnostics','Always active; privacy-filtered')
    elif action=='verify':
        original,recovery=row['original'],row['recovery']
        add('Original files',original['files']);add('Logical bytes',original['logical_bytes']);add('Invalid resources',original['invalid'])
        for k,v in sorted(original.get('archives',{}).items()):add('Archives / '+k,v)
        for k,v in sorted(original.get('indexes',{}).items()):add('Indexes / '+k,v)
        for k,v in sorted(original.get('historical_revision_counts',{}).items()):add('Historical revisions / '+k.replace('_',' '),v)
        for k,v in sorted(recovery.items()):add('Recovery / '+k.replace('_',' '),v)
        for k,v in sorted(row.get('device_archive',{}).items()):add('Device archive / '+k.replace('_',' '),v)
        for k,v in sorted(row.get('guides',{}).items()):add('Device guides / '+k,v)
        for k,v in sorted(row.get('downloads',{}).items()):add('Public downloads / '+k,v)
    elif action=='dashboard':
        archives=row['encrypted'];add('Data Farm password set',flag(row.get('configured')))
        add('Encrypted archives',len(archives));add('Verified archives',f"{sum(a.get('verified') is True for a in archives)}/{len(archives)}")
        add('Total archive bytes',sum(a['bytes'] for a in archives))
        for a in archives:
            add('Archive',a['archive']);add('  Verified',flag(a.get('verified')));add('  SHA-256',a['sha256']);add('  Encryption',a.get('encryption','Unknown'))
            if 'attachment_present' in a:add('  Diagnostic ZIP included',flag(a['attachment_present']))
            if 'sent_to_razer' in a:add('  Sent to Razer',flag(a['sent_to_razer']))
    else:raise ValueError('Unsupported human-readable command')
    width=max((len(k) for k,_ in rows),default=0)
    return 'Razer Synapse 4 Offline — Docker v0.20 | '+action.upper()+'\n'+'\n'.join(f'{k:<{width}} : {v}' for k,v in rows)

