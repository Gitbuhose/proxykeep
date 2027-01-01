<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/brand/proxykeep-wordmark-dark.png">
    <img alt="ProxyKeep" src="docs/brand/proxykeep-wordmark-light.png" width="420">
  </picture>
</p>

# ProxyKeep (Kurzfassung)

> [!WARNING]
> **Frühe Version (v0.4).** ProxyKeep ist gegen die automatischen Tests und eine
> Testinstanz von NPM 2.17.1 geprüft, hatte zwei Sicherheitsprüfungen und vor v0.3 und
> v0.4 unabhängige Prüfungen und läuft in einer echten Umgebung (Wechsel mit Rückgängig,
> ein Upload, ein Aufräumen, ein Versand an ein SSH-Ziel, eine Zertifikatsbestellung);
> breiterer Einsatz fehlt noch. Es ändert Zertifikate an laufenden Proxy Hosts: einen
> Wechsel zuerst an Hosts ausprobieren, die kurz ausfallen dürfen, eine Sicherung von NPMs
> `/data` bereithalten und Auffälliges bitte in den Issues melden.

Ein kleiner Container neben **Nginx Proxy Manager** und **AdGuard Home**:

1. **Eigenes Zertifikat mit einem Klick verteilen** – hochladen, prüfen, alle Proxy Hosts
   umstellen, protokollieren, rückgängig machen.
2. **Proxy Host und DNS-Rewrite in einem Schritt anlegen**, dazu ein Abgleich, wo NPM und
   DNS auseinanderlaufen.
3. **Zertifikate per ACME mit EAB** (gekaufte Zertifikate kommerzieller Anbieter) im
   Hintergrund bestellen und mit einem Klick oder von selbst verteilen.

> **Stand:** v0.4, eine frühe Version (Stufen 1 bis 4 gebaut). ProxyKeep zeigt Übersicht,
> Proxy Hosts, Zertifikate und DNS-Abgleich, lädt ein eigenes Zertifikat mit
> Schlüsselprüfung hoch, stellt Proxy Hosts darauf um (Prüfung, Protokoll je Host,
> TLS-Probe, Rückgängig), räumt abgelaufene Zertifikate auf, legt Proxy Hosts mit
> DNS-Rewrites an, repariert Rewrites aus dem Abgleich, macht Änderungen an Hosts und
> Rewrites rückgängig und schickt Zertifikat und Schlüssel per SSH an weitere Ziele. Neu in
> v0.4: Zertifikate bei einer kommerziellen ACME-CA bestellen und auf Wunsch von selbst
> ausrollen. Es läuft in einer echten Umgebung; breiterer Einsatz fehlt noch. Das Ausrollen
> ohne Klick lief bisher nur gegen eine Testinstanz des NPM.

Drei Designs sind eingebaut und unten auf jeder Seite umschaltbar (gilt je Browser):
**Schaltplan** (hell, Standard), **Tresor** (dunkel, Menü in einer Seitenleiste) und
**Stempel** (Schwarz-Weiß mit einer Signalfarbe).

Die ausführliche Anleitung steht in der [englischen README](README.md). Das Wichtigste:

- ProxyKeep **direkt über seinen Port** aufrufen, nicht über den NPM – sonst sperrt ein
  falsch verteiltes Zertifikat das Werkzeug selbst aus.
- **Nicht ins Internet stellen.**
- **Ohne HTTPS geht alles im Klartext durchs Netz:** Passwort, Sitzung und hochgeladene
  Schlüssel. ProxyKeep ein eigenes Zertifikat geben (`TLS_CERT_FILE`, `TLS_KEY_FILE`,
  Zeilen in `compose.yaml`). ProxyKeep warnt auf der Übersicht, der Verbindungsseite und
  im Log vor jeder ungeschützten Verbindung.
- **NPM auf demselben Docker-Host:** ProxyKeep in das Docker-Netz des NPM legen –
  `compose.npm.yaml` dazuholen, in `.env` `NPM_NETWORK=<Netz des NPM-Containers>` und
  `NPM_URL=http://<NPM-Containername>:81`, Start mit
  `docker compose -f compose.yaml -f compose.npm.yaml up -d` (oder
  `COMPOSE_FILE=compose.yaml:compose.npm.yaml` in `.env`). Mit der Host-Adresse geht
  es auch, ProxyKeep warnt dann aber vor Klartext, weil es die eigene Host-Adresse nicht
  erkennt. Andere Container im NPM-Netz teilen sich das Netz mit dem Klartext; laufen dort
  weitere Dienste, NPM und ProxyKeep besser in ein eigenes Netz legen
  (`docker network connect`, siehe README „Where NPM runs“).
- **NPM auf einem anderen Host:** Die Klartext-Warnung ist berechtigt. Den Admin-Port per
  HTTPS-Proxy-Host im NPM erreichbar machen (`NPM_URL=https://…`; diesen Proxy Host erst
  in einem eigenen Lauf umstellen, wenn die anderen geklappt haben) oder ein Netz nur für
  die beiden Hosts nutzen (VLAN, VPN). Für AdGuard Home gilt dasselbe.
- **Neuer Proxy Host** (Seite „Proxy Hosts“): legt den Host im NPM an, liest ihn zurück
  (bei nginx-Fehler oder Abweichung wird er wieder entfernt) und danach je Name den
  Rewrite `Name → REWRITE_TARGET` in AdGuard – außer der Eintrag ist schon da, der Name
  erreicht den NPM schon (z. B. über eine Wildcard) oder es gibt einen eigenen Eintrag mit
  anderer Antwort (bleibt unangetastet). Vorgaben: SSL erzwingen, HTTP/2, HSTS, Exploits
  blocken und Websockets an; HSTS für Subdomains nie. Keine Wildcard-Namen.
- **DNS-Abgleich mit Buttons:** fehlenden Rewrite anlegen, Rewrite auf NPM-Adresse aufs
  Rewrite-Ziel richten, ausgeschalteten einschalten, verwaisten löschen – jeweils mit
  Bestätigungsseite. Änderungen an Hosts und Rewrites lassen sich im Verlauf rückgängig
  machen, solange der Eintrag noch so ist, wie ProxyKeep ihn hinterlassen hat.
- **Ziele mit Agent** (Seite „Ziele“): Ein kleines Programm auf dem Ziel holt das Zertifikat
  selbst ab, ohne SSH-Zugang. Formular ausfüllen, die angezeigte Zeile auf dem Ziel in einer
  Root-Shell (`sudo -i`) einfügen, fertig. Das Ziel braucht `curl`, Python ab 3.9 und Zugang
  zu ProxyKeep auf Port 8439 (steht in `compose.yaml`); `AGENT_ADDRESS` gibt die Adresse in der Zeile
  vor. Bis das Ziel ihn geholt hat, liegt der Schlüssel verschlüsselt unter `/data/agents`; nur das Ziel
  kann ihn öffnen. Nach geänderten Einstellungen dort eine neue Zeile einfügen.
- **SSH-Ziele** (Seite „Ziele“): Dienste außerhalb von NPM bekommen nach einem Upload
  Kette und Schlüssel per SSH, im Hintergrund, mit Ergebnis je Ziel (grün, rot, gelb =
  erneut senden). Auf dem Ziel läuft ein Empfänger als Forced Command; der Host-Key wird
  beim Anlegen per Fingerabdruck bestätigt und danach festgehalten. Client-Schlüssel:
  Ed25519 ohne Passphrase in `SSH_KEY_FILE` (siehe `secrets/README.md`). Erneut senden geht
  ohne NPM über „An Ziele senden“. Die Seite eines Ziels zeigt einen
  Einrichtungsblock, der dort als root eingefügt wird und `authorized_keys` einträgt
  (Absenderadresse in `SSH_SOURCE`). Für Dienste ohne eigenen Empfangsbefehl gibt es den
  Empfänger `proxykeep/target/proxykeep-receive` (Python ab 3.9, Einstellungen in
  `/etc/proxykeep-receive.conf`); die Seite zeigt auch dafür einen Installationsblock. Einzelheiten in der englischen README.
- **Zertifikat bestellen** (Seite „Bestellungen“): `ACME_DIRECTORY`, `ACME_KEY_SECRET_FILE`,
  `ACME_DNS_PROVIDER` (bisher `ionos`) mit API-Schlüssel und `ACME_NAMES` setzen, dann unter
  „Einrichten“ das Konto bei der CA anlegen oder das eines anderen ACME-Programms (z. B.
  certbot) übernehmen und den DNS-Anbieter ausprobieren. Ab 20 Tagen vor Ablauf startet eine
  Bestellung von selbst. Ins NPM und auf die Hosts kommt das Ergebnis per Klick, mit
  `ACME_ROLLOUT=auto` von selbst. Einzelheiten in der englischen README.
- Für ProxyKeep einen **eigenen NPM-Benutzer** ohne Administratorrechte anlegen: „Proxy
  Hosts“ und „Certificates“ verwalten, Sichtbarkeit „Alle Elemente“; „Access Lists“
  ansehen, wenn neue Hosts eine Access List bekommen sollen. Ein in der
  Oberfläche angelegter Benutzer hat **kein Passwort**, bis man es im ⋮-Menü per „Set
  Password“ setzt; bis dahin lehnt der NPM die Anmeldung ab.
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
