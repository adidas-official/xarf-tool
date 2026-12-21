# XARF Tool

Generátor XARF (eXchange Abuse Report Format) reportů pro CSIRT.CZ.

## Instalace

```bash
cd /home/kali/projects/xarf-tool
python3 -m venv .venv
.venv/bin/pip install xarf requests python-dotenv
```

## Konfigurace

Vytvoř soubor `.env` v kořeni projektu:

```bash
# URLScan.io (volitelné)
URLSCAN_API_KEY=your-api-key-here

# VirusTotal (volitelné)
VT_API_KEY=your-api-key-here
```

## Použití

```bash
.venv/bin/python3 create_xarf.py -t phishing -u "URL" [parametry]
```

### Základní parametry

| Parametr | Popis |
|----------|-------|
| `-t, --type` | Typ reportu (povinné) |
| `-u, --url` | URL incidentu (povinné) |
| `--ticket_id` | ID tiketa → abuse+{ticket_id}@csirt.cz |
| `--description` | Popis incidentu |

### Volitelné parametry

| Parametr | Popis |
|----------|-------|
| `-s, --screenshot` | Cesta k screenshotu (volitelné pro phishing) |
| `--urlscan` | Spustit urlscan.io scan (přidá Proof do description) |

### Phishing parametry

| Parametr | Popis |
|----------|-------|
| `--target_brand` | Cílová značka (např. "Fio banka") |
| `--cloned_site` | Klonovaný web |
| `--lure_type` | Typ lákadla |
| `--credential_fields` | Formulářová pole (comma-separated) |

### Příklady

```bash
# Phishing - základní
python create_xarf.py -t phishing \
  -u "https://phishing.com/login" \
  --ticket_id "2026121628000311"

# Phishing s screenshotem
python create_xarf.py -t phishing \
  -u "https://phishing.com/login" \
  --ticket_id "2026121628000311" \
  -s "screenshots/screen.png" \
  --target_brand "Fio banka" \
  --cloned_site "https://www.fio.cz"

# Phishing s urlscan.io proof
python create_xarf.py -t phishing \
  -u "https://phishing.com/login" \
  --ticket_id "2026121628000311" \
  --urlscan

# Malware
python create_xarf.py -t malware -u "https://malware.com/payload.exe" --ticket_id "2026121628000312"

# Seznam typů
python create_xarf.py --list-types
```

## Podporované typy

- **content**: phishing, malware, fraud, csam, csem, exposed_data, brand_infringement, suspicious_registration, remote_compromise
- **messaging**: spam, bulk_messaging
- **connection**: login_attack, port_scan, ddos, scraping, sql_injection, vulnerability_scan, infected_host, reconnaissance
- **copyright**: copyright, cyberlocker, link_site, p2p, usenet, ugc_platform
- **vulnerability**: cve, misconfiguration, open_service
- **infrastructure**: botnet, compromised_server
- **reputation**: blocklist, threat_intelligence

## Known Issues

- Confidence s float hodnotami (např. 0.75) nefunguje kvůli bugu v xarf knihovně. Skript automaticky zaokrouhuje na 0 nebo 1.
