#!/usr/bin/env python3
"""HTTP GET without any proxy from environment; prints the body (the client IP
as seen by the lab website). Usage: fetch.py URL [TIMEOUT_SECONDS]."""
import sys
import urllib.request


def main():
    url = sys.argv[1]
    timeout = float(sys.argv[2]) if len(sys.argv) > 2 else 5.0
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=timeout) as r:
            sys.stdout.write(r.read().decode().strip() + "\n")
    except Exception as e:  # any failure is a failed fetch
        sys.stderr.write("fetch failed: %s\n" % e)
        sys.exit(1)


if __name__ == "__main__":
    main()
