# Mehrbenutzer-Test mit Android-Smartphones (privates WLAN)

**Nur fiktive Konten, keine Uni-Mitarbeiterdaten.** Das Demo-Skript erzeugt
eine temporäre Datenbank mit fünf zufällig erzeugten Zugangsdaten.
Beim Beenden werden sämtliche Testdaten gelöscht.

## 1. PC-Browser ohne Zertifikat

    python -m pip install -r requirements.txt
    python scripts/demo_server.py --port 8765

Browser-Adresse: http://127.0.0.1:8765 (nur auf diesem PC).
Fünf Zugangsdaten werden ausschließlich im Terminal ausgegeben.
Verschiedene Browserprofile simulieren verschiedene Geräte.

## 2. Zwei Android-Geräte im selben privaten WLAN

Voraussetzungen:

- Ein eigener Testcomputer mit einer konkreten privaten IPv4-Adresse,
  beispielsweise `192.168.1.23`, und passender Firewall.
- Ein von der Android-App **systemweit vertrauenswürdiges** TLS-Zertifikat
  samt privatem Schlüssel für einen eigenen DNS-Namen.
- Dieser DNS-Name muss im WLAN auf die private IP des Computers zeigen.
- Ein eng begrenztes RFC1918-WLAN-Clientnetz, z. B. `192.168.1.0/24`.
  Ein fremdes oder öffentliches Netz wird abgelehnt.
- Keinen Server-Port ins öffentliche Internet weiterleiten.

Beispiel mit **Platzhalteradressen** (an die tatsächliche Umgebung anpassen):

    python scripts/demo_server.py --bind 192.168.1.23 --allow-cidr 192.168.1.0/24 --cert /sicher/fullchain.pem --key /sicher/privkey.pem --port 8765

Die zwei Android-Apps verwenden denselben zentralen HTTPS-Testserver,
z. B. `https://testserver.example.org:8765`, wenn das Zertifikat
genau diesen Namen abdeckt und dieser im privaten WLAN auf
`192.168.1.23` auflöst. Die App akzeptiert weder HTTP noch
ungültige oder nicht vertraute Zertifikate.

**Achtung:** Selbstsignierte oder nur auf dem Smartphone als
Benutzerzertifikat installierte Zertifikate sind in der Android-WebView
nicht automatisch vertrauenswürdig. SSL-Zertifikatsprüfungen dürfen
nicht deaktiviert werden. Falls kein passendes Zertifikat vorliegt,
zuerst nur lokal auf dem PC testen.

## 3. Kontrollierte Mehrbenutzerprüfung

1. Im Admin-Profil anmelden; zweites Profil auf Smartphone A und drittes
   Profil auf Smartphone B verwenden.
2. A einstempeln: Admin sieht den Status nach spätestens 30 Sekunden,
   solange die Teamseite sichtbar ist.
3. B einstempeln, dann pausieren: Admin sieht die getrennten Zustände.
4. Mitarbeitendenansicht: A sieht nur A, B nur B; Dienstplan nur eigenes Konto.
5. Im Admin-Profil die persönlichen Pläne eintragen und Prüfhilfen ansehen.
6. Testserver mit Strg+C beenden; alle fiktiven Daten werden gelöscht.

Die Stempeluhr speichert keine Buchungen offline. Bei Netzwerkfehlern
muss die serverseitige Buchung überprüft werden, bevor erneut gestempelt wird.

## 4. Keine Produktivfreigabe

Der Testserver verarbeitet keine dienstlichen Mitarbeiterdaten und ersetzt
keine Uni-IT-, Datenschutz-, Personal- oder Betriebsratsprüfung.
Für den Echtbetrieb wird ein separater verwalteter Server benötigt.
