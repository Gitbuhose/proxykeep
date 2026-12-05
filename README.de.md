<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/proxykeep-wordmark-dark.png">
    <img alt="ProxyKeep" src="docs/brand/proxykeep-wordmark-light.png" width="420">
  </picture>
</p>

# ProxyKeep (Kurzfassung)

> [!WARNING]
> **Alpha – ProxyKeep ist in der Testphase.** Es läuft gegen die automatischen Tests und
> eine Testinstanz von NPM 2.17.1, ist aber noch nicht in echten Umgebungen erprobt. Es
> ändert Zertifikate an laufenden Proxy Hosts: zuerst an Hosts ausprobieren, die kurz
> ausfallen dürfen, eine Sicherung von NPMs `/data` bereithalten und Auffälliges bitte in
> den Issues melden.

Ein kleiner Container neben **Nginx Proxy Manager** und **AdGuard Home**:

1. **Eigenes Zertifikat mit einem Klick verteilen** – hochladen, prüfen, alle Proxy Hosts
   umstellen, protokollieren, rückgängig machen.
2. **Proxy Host und DNS-Rewrite in einem Schritt anlegen**, dazu ein Abgleich, wo NPM und
   DNS auseinanderlaufen.
3. **Später: Zertifikate per ACME mit EAB** (gekaufte Zertifikate kommerzieller Anbieter) holen
   und automatisch verteilen.

> **Stand:** Alpha, in der Testphase (Stufe 2 gebaut). ProxyKeep zeigt Übersicht, Proxy
> Hosts, Zertifikate und DNS-Abgleich, lädt ein eigenes Zertifikat mit Schlüsselprüfung
> hoch, stellt Proxy Hosts darauf um (Prüfung, Protokoll je Host, TLS-Probe, Rückgängig)
> und räumt abgelaufene Zertifikate auf. Noch nicht in echten Umgebungen erprobt.

Die ausführliche Anleitung steht in der [englischen README](README.md). Das Wichtigste:

- ProxyKeep **direkt über seinen Port** aufrufen, nicht über den NPM – sonst sperrt ein
  falsch verteiltes Zertifikat das Werkzeug selbst aus.
- **Nicht ins Internet stellen.**
- **Ohne HTTPS geht alles im Klartext durchs Netz:** Passwort, Sitzung und hochgeladene
  Schlüssel. ProxyKeep ein eigenes Zertifikat geben (`TLS_CERT_FILE`, `TLS_KEY_FILE`,
  Zeilen in `compose.yaml`) und ProxyKeep und NPM in ein Docker-Netz legen
  (`NPM_URL=http://<NPM-Containername>:81`). ProxyKeep warnt auf der Übersicht, der
  Verbindungsseite und im Log vor jeder ungeschützten Verbindung.
- Für ProxyKeep einen **eigenen NPM-Benutzer** ohne Administratorrechte anlegen: „Proxy
  Hosts“ und „Certificates“ verwalten, Sichtbarkeit „Alle Elemente“.
- Passwörter gehören in Dateien unter `secrets/` (siehe `secrets/README.md`), alle
  übrigen Einstellungen in `.env` (Vorlage `.env.example`).
- Der DNS-Abgleich löst Namen über den Resolver des Containers auf. Fragt der Docker-Host
  nicht den internen DNS-Server, `dns:` für den Dienst in `compose.yaml` setzen.
- Für den Wechsel muss die Kette zu einer vertrauten CA führen: System-CAs des Containers
  oder eine eigene CA per `EXTRA_CA_FILE`. Nach dem ersten Host prüft ProxyKeep per TLS
  am NPM (Standard: Host aus `NPM_URL`, Port 443; `NPM_TLS_PROBE`), ob das neue
  Zertifikat ausgeliefert wird.
- Den privaten Schlüssel hält ProxyKeep nur im Speicher. Der NPM schreibt hochgeladene
  Schlüssel allerdings in sein eigenes Log, und nach dem Löschen eines Zertifikats bleiben
  dessen Dateien samt Schlüssel unter `/data/custom_ssl/npm-<id>/` liegen.
- Beim ersten Start steht ein Einrichtungscode im Log (`docker compose logs proxykeep`);
  damit legt man unter `/setup` das Administrator-Konto an.

Lizenz: GPL-3.0-or-later.
