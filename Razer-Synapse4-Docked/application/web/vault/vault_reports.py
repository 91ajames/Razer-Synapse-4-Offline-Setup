"""Stable names and safe display metadata for the encrypted Vault popup."""
import datetime, json, os, secrets
import vault

# Presentation-only aliases. Keep the physical ZIP, index and SHA-256 unchanged.
# The ledger is private, persistent and serialized with feedback publication.
NUMBER_LIMIT=4*1024**2

def received_time(value):
    dt=datetime.datetime.fromisoformat(value)
    if dt.tzinfo is None:raise ValueError('timestamp without timezone')
    return dt.astimezone(datetime.timezone.utc)

def display_date(value):
    from farm_maintenance import ZONE
    return received_time(value).astimezone(ZONE).strftime('%m/%d/%y %H:%M:%S %Z')


def delete_report(ident):
    if not isinstance(ident,str) or not vault.ID.fullmatch(ident):
        raise ValueError('report ID')
    with vault.locked():
        root=vault.store()
        report=root/ident
        if not report.exists():raise FileNotFoundError
        row=vault.read_index(report)
        if {p.name for p in report.iterdir()} != {row['archive'],'index.json'}:
            raise ValueError('unexpected report contents')
        # Withdraw the exact verified pair together. Keep its number reserved.
        trash=root/('.delete-'+secrets.token_hex(16))
        report.rename(trash)
        try:
            (trash/row['archive']).unlink()
        except OSError:
            trash.rename(report)
            raise
        (trash/'index.json').unlink()
        trash.rmdir()
        vault.syncdir(root)


def numbered_reports():
    with vault.locked():
        p=vault.control()/'report-numbers.json'
        if p.exists() or p.is_symlink():
            ledger=json.loads(vault.safe_read(p,NUMBER_LIMIT),object_pairs_hook=vault.feedback.unique)
            if not isinstance(ledger,dict) or set(ledger)!={'schema','numbers'} or ledger['schema']!=1:raise ValueError('invalid numbering ledger')
            numbers=ledger['numbers']
            if not isinstance(numbers,dict) or any(not vault.ID.fullmatch(k) or type(v)!=int or v<1 for k,v in numbers.items()) or sorted(numbers.values())!=list(range(1,len(numbers)+1)):raise ValueError('invalid report numbers')
        else:numbers={}
        rows=vault.inspect_reports(verify_digest=False)
        valid=sorted((r for r in rows if r.get('verified') is not False),key=lambda r:(received_time(r['received_utc']),r['id']))
        changed=False
        for r in valid:
            if r['id'] not in numbers:
                numbers[r['id']]=len(numbers)+1;changed=True
        if changed:
            data=vault.json_bytes({'schema':1,'numbers':numbers})
            if len(data)>NUMBER_LIMIT:raise OSError('numbering ledger limit')
            temp=p.with_name('.report-numbers-'+secrets.token_hex(16))
            try:
                vault.feedback.write(temp,data);os.replace(temp,p);vault.syncdir(p.parent)
            finally:temp.unlink(missing_ok=True)
        return [{**r,'number':numbers[r['id']],'download_name':'Feedback_'+str(numbers[r['id']])+'_'+r['archive'][len('Feedback_'):]} for r in valid]+[r for r in rows if r.get('verified') is False]

def unlock_method(r):
    source=r['password_source']
    return ({'email':'Email address (lowercase)','selected_serial':'Selected device serial',
             'fallback':'Original archive password'}.get(source['method']) or
            source['category'].title()+' serial (product '+str(source['product_id'])+')')


