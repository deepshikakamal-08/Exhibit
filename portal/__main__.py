"""Start the portal: python -m portal"""
import socket
import sys

import segno
import uvicorn

from . import config as c
from . import marks
from .seed import build


def lan_ips():
    """This laptop's network addresses, the most likely one first."""
    ips = [i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("10.255.255.255", 1))  # UDP connect sends nothing, it only picks a network card
            ips.insert(0, s.getsockname()[0])
        except OSError:
            pass  # no default route, for example when this laptop is the hotspot
    return [ip for ip in dict.fromkeys(ips) if not ip.startswith(("127.", "169.254."))]


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    if not c.STATE.exists():
        build()
        print("No data found, so clean logs and marks were created.")
    marks.write_users()  # the password always matches the hint, even after New Year
    ips = lan_ips()
    print("\nDEMO EXAM PORTAL (fake data). The phone must be on the same Wi-Fi.")
    if ips:
        url = f"http://{ips[0]}:{c.PORT}"
        print(f"\n  Phone URL: {url}\n")
        segno.make(url).terminal(compact=True)
        for ip in ips[1:]:
            print(f"  If that does not open, try http://{ip}:{c.PORT}")
    else:
        print(f"\n  No network found. Only this laptop can open http://localhost:{c.PORT}")
    print(flush=True)
    # proxy_headers off: the client IP in the logs is always the real connection
    uvicorn.run("portal.app:app", host=c.HOST, port=c.PORT, proxy_headers=False, log_level="warning")


if __name__ == "__main__":
    main()
