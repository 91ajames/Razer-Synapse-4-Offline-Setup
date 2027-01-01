#!/usr/bin/env python3
"""Canonical host entry point; run with Python 3.11+ and Docker Engine."""
import sys
from pathlib import Path
SOURCE = Path(__file__).resolve().parent/'application'
sys.path.insert(0, str(SOURCE))
from source_layout import GROUPS
sys.path[1:1] = [str(SOURCE/folder) for folder in GROUPS]

def run():
    if sys.argv[1:]==['upgrade-here']:
        # Run the staged manager for a source layout transition. Keep all
        # snapshots, locks and persistent settings in the active installation.
        import host
        staged=host.ROOT
        active=Path.cwd().resolve()
        if (active==staged or active in staged.parents or staged in active.parents or
                any(not (active/n).is_file() or (active/n).is_symlink()
                    for n in ('.env','SOURCE_SHA256.txt','State/prepared','razerctl')) or
                (active/'State').is_symlink()):
            print('ERROR: run the staged command from the active Docker v0.20 directory.',file=sys.stderr)
            return 1
        host.ROOT=active
        host.CFG=active/'.env'
        host.STATE=active/'State'
        host.EVIDENCE=active/'TestResults'/'Release'
        sys.argv[1:]=['upgrade',str(staged)]
    from management import entry
    return entry()

if __name__=='__main__':
    raise SystemExit(run())
