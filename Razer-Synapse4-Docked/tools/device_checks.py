"""Client checks for local routing and original Windows publisher information."""
import argparse
import http.client
import ipaddress
import json
import os
from pathlib import Path
import ssl
import subprocess
import sys

from tools import device_archive as archive, verify_tls
from tools.device_snapshot import INDEX

# The client runs directly from the extracted source tree, outside the server.
BLOCKED=tuple("""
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
LAN=tuple(map(ipaddress.ip_network,('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','127.0.0.0/8','::1/128','fc00::/7')))


def network(server,check_dns=False,check_blocks=False):
    address=ipaddress.ip_address(server)
    if not any(address in subnet for subnet in LAN) or '%' in server:
        raise ValueError('Use the LAN address of this server')
    ip=str(address)
    ctx=ssl.create_default_context()
    rows=[]
    for host in (*verify_tls.NAMES,'dl.razerzone.com','dl.razer.com',*BLOCKED):
        row={'host':host,'tls':False,'dns':None,'status':None}
        if check_dns:
            try:
                row['dns']=verify_tls.address_set(host)=={ip}
            except (OSError,ValueError):
                row['dns']=False
        conn=verify_tls.DirectHTTPS(host,ip,ctx)
        conn.timeout=5
        test=check_blocks and host in BLOCKED
        try:
            conn.connect()
            row['tls']=True
            if test:
                conn.request('GET','/api/v1/resources',headers={'Connection':'close'})
                response=conn.getresponse()
                row['status']=response.status
                row['empty']=not response.read(1)
        except (OSError,ValueError,http.client.HTTPException) as e:
            row['error']=type(e).__name__
        finally:
            conn.close()
        row['pass']=(row['tls'] and row['dns'] is not False and
                     (not test or (row['status']==403 and row.get('empty') is True)))
        rows.append(row)
    return {'mode':'network','pass':all(r['pass'] for r in rows),'rows':rows}


SCRIPT=r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$s = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $env:RAZER_CHECK_FILE
$n = ''
if ($s.SignerCertificate) {
    $n = $s.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
}
[PSCustomObject]@{status=$s.Status.ToString(); publisher=$n} | ConvertTo-Json -Compress
"""


def signature(path):
    exe=Path(os.environ['SystemRoot'])/'System32'/'WindowsPowerShell'/'v1.0'/'powershell.exe'
    if not exe.is_absolute() or not exe.is_file():
        raise ValueError('Windows PowerShell unavailable')
    p=subprocess.run([str(exe),'-NoLogo','-NoProfile','-NonInteractive','-Command',SCRIPT],
        env=dict(os.environ,RAZER_CHECK_FILE=str(path)),stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,timeout=60,check=True)
    result=json.loads(p.stdout.decode('utf-8-sig'))
    if (not isinstance(result,dict) or result.get('status') not in
            ('Valid','UnknownError','NotSigned','HashMismatch','NotTrusted','NotSupportedFileFormat','Incompatible')
            or not isinstance(result.get('publisher'),str)):
        raise ValueError('Unrecognized Windows status')
    name=''.join(c for c in result['publisher'] if c.isprintable())[:200]
    return result['status'],name


def publishers(folder,files):
    items={h:r for h,r in files.items() if r['kind']=='manufacturer'}
    locations={}
    archive.scan(items,{'archive':folder},locations=locations)
    rows=[]
    for h,(path,stamp) in sorted(locations.items()):
        def verify():
            with archive.checked_file(path,stamp) as stream:
                if (archive.file_hash(stream)!=h or archive.stamp(os.fstat(stream.fileno()))!=stamp
                        or archive.stamp(path.lstat())!=stamp):
                    raise ValueError('Package changed')
        verify()
        try:
            status,name=signature(path)
        except (OSError,subprocess.SubprocessError,ValueError,KeyError):
            status,name='Unavailable',''
        verify()
        rows.append({'names':items[h]['names'],'sha256':h,'status':status,'publisher':name})
    return {'mode':'publishers','checked':len(rows),'absent':len(items)-len(rows),'rows':rows,
            'pass':bool(rows) and all(r['status']=='Valid' and r['publisher'] for r in rows)}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    commands=parser.add_subparsers(dest='action',required=True)
    n=commands.add_parser('network',help='Check TLS at a specified local address using Python client trust')
    n.add_argument('--server',required=True,help='Private LAN IP of Docker')
    n.add_argument('--check-dns',action='store_true',help='Require each name to resolve only to that IP')
    n.add_argument('--check-blocks',action='store_true',help='Add one GET per blocked name and require an empty 403')
    p=commands.add_parser('publishers',help='Check original package signatures using Windows PowerShell')
    p.add_argument('directory',type=Path)
    try:
        if argv is None:
            argv=sys.argv[1:]
        args=parser.parse_args(argv)
        if args.action=='network':
            result=network(args.server,args.check_dns,args.check_blocks)
        else:
            if os.name!='nt':
                parser.error('Run this check on Windows with the original files.')
            directory=args.directory.absolute()
            if directory.drive.startswith('\\') or not directory.drive:
                parser.error('Use a local drive containing the original files.')
            result=publishers(directory,json.loads(INDEX)['files'])
    except (ValueError,OSError,RuntimeError):
        print('Check incomplete. Confirm the server IP or the local folder and file integrity.',file=sys.stderr)
        return 2
    print(json.dumps(result,indent=2,ensure_ascii=True))
    return 0 if result['pass'] else 1


if __name__=='__main__':
    raise SystemExit(main())
