"""Offline device inventory and optional verification utilities."""
from pathlib import Path
import sys
APPLICATION_DIR = Path(__file__).resolve().parent.parent / 'application'
if APPLICATION_DIR.is_dir():
    sys.path.insert(0, str(APPLICATION_DIR))
else:
    APPLICATION_DIR = Path(__file__).resolve().parent.parent
