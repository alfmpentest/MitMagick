# ── mitmagick/deps.py ── part of the MitMagick package (assembled by
# mitmagick/__init__.py, which execs these per-concern files into ONE shared
# namespace in order). Names from earlier files (tk, C, requests, …) are
# already defined when this runs; this file is NOT meant to import standalone.

#!/usr/bin/env python3
"""
MitMagick - AI-powered bug bounty reconnaissance tool
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import threading
import heapq
from concurrent.futures import ThreadPoolExecutor
import json
import hashlib
import base64
import math
import os
import time
from datetime import datetime
from collections import deque, defaultdict
import itertools
import random
import html as _html
from pathlib import Path
import re
import uuid
import warnings
import socketserver
import tempfile
import queue
from urllib.parse import urljoin, urlparse, parse_qs, urlencode, quote, unquote


# ── Hide hidden (dot-prefixed) files/dirs in every Tk file dialog ──────────
# Tk's file dialog reads a global var to decide whether to list dot-files. Set
# it off (and drop the reveal toggle) before each dialog so loaders — the
# Fuzzer wordlist picker, graph open/save, PNG export, … — never expose
# ~/.ssh, ~/.zshrc and friends. Wrapping the filedialog entry points applies
# this to every call site, present and future, from one place.
def _suppress_hidden_in_dialogs():
    root = getattr(tk, '_default_root', None)
    if root is None:
        return
    try:
        # Force Tk to source its file-dialog implementation so the namespace
        # vars exist (the bogus option raises TclError after sourcing it).
        root.tk.call('tk_getOpenFile', '-invalidoption')
    except tk.TclError:
        pass
    for _var, _val in (('::tk::dialog::file::showHiddenVar', '0'),
                       ('::tk::dialog::file::showHiddenBtn', '0')):
        try:
            root.tk.call('set', _var, _val)
        except tk.TclError:
            pass


def _no_hidden(_fn):
    def _wrapped(*args, **kwargs):
        _suppress_hidden_in_dialogs()
        return _fn(*args, **kwargs)
    return _wrapped


for _fd_name in ('askopenfilename', 'askopenfilenames',
                 'asksaveasfilename', 'askdirectory'):
    _fd_orig = getattr(filedialog, _fd_name, None)
    if _fd_orig is not None:
        setattr(filedialog, _fd_name, _no_hidden(_fd_orig))


_boot('  importing networkx…')
try:
    import networkx as nx
    NX_AVAILABLE = True
except ImportError:
    NX_AVAILABLE = False

_boot('  importing matplotlib + numpy…')
try:
    import matplotlib
    matplotlib.use('TkAgg')
    import numpy as np
    import matplotlib.pyplot as plt
    import matplotlib.patches as mpatches
    from matplotlib.collections import LineCollection
    from matplotlib.offsetbox import OffsetImage, AnnotationBbox
    from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
    MPL_AVAILABLE = True
except ImportError:
    MPL_AVAILABLE = False

_boot('  importing selenium…')
try:
    from selenium import webdriver
    from selenium.webdriver.firefox.options import Options as FirefoxOptions
    from selenium.webdriver.firefox.service import Service as FirefoxService
    from selenium.webdriver.chrome.options import Options as ChromeOptions
    from selenium.webdriver.chrome.service import Service as ChromeService
    from selenium.webdriver.common.by import By
    from selenium.webdriver.common.keys import Keys
    from selenium.webdriver.support.ui import WebDriverWait
    from selenium.common.exceptions import WebDriverException, TimeoutException
    SELENIUM_AVAILABLE = True
except ImportError:
    SELENIUM_AVAILABLE = False

_boot('  importing requests…')
try:
    import requests
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    REQUESTS_AVAILABLE = True
except ImportError:
    REQUESTS_AVAILABLE = False

# Certificate authority + per-host leaf certs for the HTTPS interceptor. Without
# `cryptography` the proxy can still relay plain HTTP and tunnel HTTPS blindly,
# but it can't decrypt/intercept TLS (no MITM certs).
_boot('  importing cryptography…')
try:
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from datetime import timedelta, timezone
    CRYPTO_AVAILABLE = True
except ImportError:
    CRYPTO_AVAILABLE = False

_boot('  importing BeautifulSoup…')
try:
    from bs4 import BeautifulSoup
    BS4_AVAILABLE = True
except ImportError:
    BS4_AVAILABLE = False

_boot('  importing ollama…')
try:
    import ollama as ollama_lib
    OLLAMA_AVAILABLE = True
except ImportError:
    OLLAMA_AVAILABLE = False

# Optional NTLM/Negotiate auth (feature #8). Present → the Auth 'ntlm' type works;
# absent → that path degrades gracefully with a "requires requests_ntlm" notice
# and the rest of MitMagick is unaffected. mTLS needs no flag (stdlib ssl).
_boot('  importing requests_ntlm…')
try:
    import requests_ntlm as requests_ntlm_lib
    REQUESTS_NTLM_AVAILABLE = True
except ImportError:
    REQUESTS_NTLM_AVAILABLE = False

# Optional fingerprinting helpers — used by fingerprint_target(). Each one is
# probed independently and silently skipped when missing.
import socket
import ssl
import subprocess
import shutil
import sqlite3            # stdlib — the SQLite session store (settings.py)

_boot('  importing Wappalyzer…')
try:
    # Wappalyzer's bundled apps.json carries a few malformed regexes; it
    # warns once per pattern at compile time (Wappalyzer.py _prepare_pattern).
    # The per-call catch_warnings() in _fp_probe_wappalyzer is unreliable here
    # because fingerprint probes run as parallel jobs and catch_warnings mutates
    # process-global state (not thread-safe), so install a process-global filter
    # that survives the threaded job runner regardless of timing.
    warnings.filterwarnings(
        'ignore', message=r'Caught .* compiling regex', module=r'Wappalyzer\..*')
    from Wappalyzer import Wappalyzer, WebPage
    WAPPALYZER_AVAILABLE = True
except Exception:
    WAPPALYZER_AVAILABLE = False

_boot('  importing dnspython…')
try:
    import dns.resolver
    DNS_AVAILABLE = True
except Exception:
    DNS_AVAILABLE = False

_boot('  importing python-whois…')
try:
    import whois as whois_lib
    WHOIS_AVAILABLE = True
except Exception:
    WHOIS_AVAILABLE = False



# Startup log: which optional libraries are missing (each one only disables its
# own feature — never fatal).
_missing = [n for n, ok in (
    ('networkx', NX_AVAILABLE), ('matplotlib', MPL_AVAILABLE),
    ('selenium', SELENIUM_AVAILABLE), ('requests', REQUESTS_AVAILABLE),
    ('cryptography', CRYPTO_AVAILABLE), ('beautifulsoup4', BS4_AVAILABLE),
    ('ollama', OLLAMA_AVAILABLE),
    ('requests_ntlm', REQUESTS_NTLM_AVAILABLE),
    ('python-Wappalyzer', WAPPALYZER_AVAILABLE), ('dnspython', DNS_AVAILABLE),
    ('python-whois', WHOIS_AVAILABLE)) if not ok]
_boot('  optional libraries missing (features disabled): ' + ', '.join(_missing)
      if _missing else '  all optional libraries available', advance=0)
del _missing
