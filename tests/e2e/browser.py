#!/usr/bin/env python3
"""$BROWSER for kinyctl in the test: logs in as $E2E_USER without a person."""
import os, sys, urllib.request
url = f"{sys.argv[1]}&user={os.environ['E2E_USER']}@example.com&ttl={os.environ.get('E2E_TTL', 3600)}"
urllib.request.urlopen(url, timeout=20).read()
