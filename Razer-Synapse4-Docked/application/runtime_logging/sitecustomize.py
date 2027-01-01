"""Emit bounded Python console records in one write (POSIX pipe atomicity).
Activated only by the runtime image; never modifies file logging or test output.
"""
import builtins, os, sys, threading

_original = builtins.print
_lock = threading.RLock()

def atomic_print(*args, sep=' ', end='\n', file=None, flush=False):
    stream = sys.stdout if file is None else file
    if stream not in (sys.__stdout__, sys.__stderr__) or end != '\n':
        return _original(*args, sep=sep, end=end, file=file, flush=flush)
    text = (' ' if sep is None else sep).join(str(a) for a in args)
    try:
        fd = stream.fileno()
        limit = min(4096, os.fpathconf(fd, 'PC_PIPE_BUF'))
    except (OSError, ValueError, AttributeError):
        return _original(*args, sep=sep, end=end, file=file, flush=flush)
    # One write per complete bounded line, including newline. No truncation of JSON.
    lines = text.split('\n')
    encoded = [(line+'\n').encode(stream.encoding or 'utf-8',errors='backslashreplace') for line in lines]
    if any(len(line)>limit for line in encoded):
        if any(' | '+c+' | ' in text for c in ('HTTP','HTTPS','CONNECTION','TLS','DIAGNOSTICS','RECOVERY','MAINTENANCE','INTEGRITY','DISCOVERY','STAGING','UPDATE')) or ' | DIAGNOSTIC | ' in text or text.startswith(('DIAGNOSTICS ', 'RECOVERY ', 'MAINTENANCE ', 'LOGGING ', 'INTEGRITY ', 'DISCOVERY ', 'STAGING ')):
            encoded=[b'LOGGING {"event":"logging_error","category":"oversized_record"}\n']
        else:
            return _original(*args, sep=sep, end=end, file=file, flush=flush)
    with _lock:
        stream.flush()
        for line in encoded:
            written=os.write(fd,line)
            if written!=len(line): raise OSError('partial console write')

if os.getenv('MIRROR_ATOMIC_LOGGING') == '1':
    builtins.print = atomic_print
