"""Independent validation checks; run explicitly through the management suite."""
from pathlib import Path
_ROOT = Path(__file__).resolve().parent.parent
APPLICATION_DIR = _ROOT / 'application' if (_ROOT / 'application' / 'service.py').is_file() else _ROOT


def http_fixture(handler, address=('127.0.0.1',0)):
    """Bind a selected handler for isolated HTTP policy tests."""
    from diagnostics import DiagnosticHTTP
    listener=DiagnosticHTTP(address)
    listener.RequestHandlerClass=handler
    return listener
