#!/usr/bin/env python3
"""Ephemerer Mehrbenutzer-Testserver (NUR fiktive Daten, nur Loopback).

Start: python scripts/demo_server.py --port 8765
Öffnen: http://127.0.0.1:8765 in separaten Browserprofilen.
Für Smartphones im LAN ist zunächst ein vertrauenswürdiger HTTPS-Proxy nötig.
"""
import argparse
import ipaddress
import ssl
import sys
import tempfile
from pathlib import Path
from http.server import ThreadingHTTPServer

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import server as app  # noqa: E402


DEMO_USERS = [
    ("Test-Administrator", "test-admin@example.invalid", "admin"),
    ("Testperson A", "test-a@example.invalid", "employee"),
    ("Testperson B", "test-b@example.invalid", "employee"),
    ("Testperson C", "test-c@example.invalid", "employee"),
    ("Testperson D", "test-d@example.invalid", "employee"),
]


def seed_demo():
    """Create five accounts, never use real users and never write credentials to Git."""
    app.init_db()
    credentials = []
    with app.conn() as db:
        if db.execute("SELECT count(*) FROM users").fetchone()[0] != 0:
            raise RuntimeError("Testdatenbank enthält bereits Benutzer.")
        for name, email, role in DEMO_USERS:
            password = app.create_user(db, None, name, email, role)
            db.execute("UPDATE users SET must_change=0 WHERE email=?", (email,))
            credentials.append((name, email, password))
    return credentials


# Nur RFC1918-WLAN, niemals WAN- oder globale Bind-Adresse.
RFC1918 = tuple(ipaddress.ip_network(network) for network in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))


def configure_network(bind, allowed_cidr=None, cert=None, key=None):
    """Validate LAN access before any test socket is opened."""
    host = ipaddress.ip_address(bind)
    if host.version != 4 or host.is_unspecified or host.is_multicast:
        raise ValueError('Nur 127.0.0.1 oder eine konkrete private IPv4-Adresse verwenden.')
    loopback = host.is_loopback
    private_lan = any(host in network for network in RFC1918)
    if not loopback and not private_lan:
        raise ValueError('Öffentliche Server-Adressen sind im Testmodus gesperrt.')
    if bool(cert) != bool(key):
        raise ValueError('HTTPS benötigt sowohl Zertifikat als auch privaten Schlüssel.')
    if not loopback:
        if not (cert and key and allowed_cidr):
            raise ValueError('LAN-Betrieb benötigt --cert, --key und --allow-cidr.')
        client_net = ipaddress.ip_network(allowed_cidr, strict=False)
        if client_net.version != 4 or not any(client_net.subnet_of(n) for n in RFC1918):
            raise ValueError('Nur ein privates RFC1918-Clientnetz ist zugelassen.')
        if host not in client_net:
            raise ValueError('Die Serveradresse muss im angegebenen Testnetz liegen.')
    elif allowed_cidr:
        raise ValueError('--allow-cidr nur für einen ausdrücklich freigegebenen WLAN-Test.')
    app.SECURE_COOKIES = bool(cert)
    app.UNI_NETWORKS = app.parse_cidrs(
        (str(ipaddress.ip_network(allowed_cidr, strict=False)) + ',' if allowed_cidr else '')
        + '127.0.0.1/32')
    app.TRUSTED_PROXY_NETWORKS = ()
    app.REQUIRE_ADMIN_MFA = False
    return bool(cert)


def main():
    parser = argparse.ArgumentParser(description="Arbeitszeit 30: lokaler Mehrbenutzer-Testserver")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--bind", default="127.0.0.1",
                        help="Standard: nur eigener PC; optional explizite RFC1918-WLAN-IP")
    parser.add_argument("--allow-cidr", default=None,
                        help="Nur private WLAN-Clientnetze, z. B. 192.168.1.0/24")
    parser.add_argument("--cert", default=None,
                        help="Vertrauenswürdige HTTPS-Zertifikatsdatei (.pem)")
    parser.add_argument("--key", default=None,
                        help="Zugehöriger privater TLS-Schlüssel (nur lokal speichern)")
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("Port muss zwischen 1024 und 65535 liegen.")
    try:
        use_tls = configure_network(args.bind, args.allow_cidr, args.cert, args.key)
        tls_context = None
        if use_tls:
            tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
            tls_context.load_cert_chain(args.cert, args.key)
    except (ValueError, OSError, ssl.SSLError) as exc:
        parser.error(str(exc))
    # Explicitly separate from existing app/user databases and service configs.
    with tempfile.TemporaryDirectory(prefix="az30-fiktiv-") as ephemeral:
        app.DATA_DIR = Path(ephemeral)
        app.DB_PATH = app.DATA_DIR / "demo.sqlite3"
        credentials = seed_demo()
        print("\nTESTBETRIEB NUR MIT FIKTIVEN DATEN.", flush=True)
        scheme = 'https' if use_tls else 'http'
        print(f"Bindung: {scheme}://{args.bind}:{args.port}", flush=True)
        if use_tls:
            print("Die Android-App muss dem Zertifikat und seinem Hostnamen vertrauen.",
                  flush=True)
        print("Fiktive Testkonten. Passwörter erscheinen nur hier:", flush=True)
        for name, email, password in credentials:
            print(f"{name}: {email}  |  Passwort: {password}", flush=True)
        print("Browserprofile/Inkognito-Fenster für verschiedene Konten nutzen.")
        print("Mit Strg+C beenden: sämtliche temporären Testdaten werden gelöscht.")
        try:
            with ThreadingHTTPServer((args.bind, args.port), app.Handler) as srv:
                srv.daemon_threads = True
                if tls_context:
                    srv.socket = tls_context.wrap_socket(srv.socket, server_side=True)
                srv.serve_forever()
        except KeyboardInterrupt:
            print("\nTestserver beendet.", flush=True)


if __name__ == "__main__":
    main()
