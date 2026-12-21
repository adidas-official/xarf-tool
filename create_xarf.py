#!/usr/bin/env python3
"""
Univerzální XARF report generátor.
Podporuje všechny typy incidentů napříč 7 kategoriemi.
Automatizuje získávání dat z urlscan.io a VirusTotal.
"""

import argparse
import base64
import json
import os
import re
import requests
import socket
import sys
import time
from pathlib import Path
from dotenv import load_dotenv

# Načtení .env souboru
load_dotenv(dotenv_path=Path(__file__).parent / ".env")

# XARF knihovna
from xarf import create_evidence, create_report

# Definice všech podporovaných kategorií a typů
XARF_TYPES = {
    "messaging": ["spam", "bulk_messaging"],
    "connection": ["login_attack", "port_scan", "ddos", "scraping", 
                   "sql_injection", "vulnerability_scan", "infected_host", "reconnaissance"],
    "content": ["phishing", "malware", "fraud", "csam", "csem", "exposed_data", 
                "brand_infringement", "suspicious_registration", "remote_compromise"],
    "copyright": ["copyright", "cyberlocker", "link_site", "p2p", "usenet", "ugc_platform"],
    "vulnerability": ["cve", "misconfiguration", "open_service"],
    "infrastructure": ["botnet", "compromised_server"],
    "reputation": ["blocklist", "threat_intelligence"],
}

# Metadata typů - která pole jsou vyžadována pro každý typ
TYPE_REQUIRED_FIELDS = {
    "phishing": ["url", "ticket_id"],
    "malware": ["url", "ticket_id"],
    "spam": ["email_path", "ticket_id"],
    "fraud": ["url", "ticket_id"],
    "csam": ["url", "classification", "detection_method", "ticket_id"],
    "csem": ["url", "exploitation_type", "detection_method", "ticket_id"],
    "exposed_data": ["url", "data_types", "exposure_method", "ticket_id"],
    "brand_infringement": ["url", "infringement_type", "legitimate_site", "ticket_id"],
    "suspicious_registration": ["url", "registration_date", "suspicious_indicators", "ticket_id"],
    "remote_compromise": ["url", "compromise_type", "ticket_id"],
    "spam": ["protocol", "smtp_from"],
    "bulk_messaging": ["protocol", "message_count", "ticket_id"],
    "login_attack": ["protocol", "ticket_id"],
    "port_scan": ["target_port", "ticket_id"],
    "ddos": ["attack_type", "ticket_id"],
    "scraping": ["target_url", "ticket_id"],
    "sql_injection": ["target_url", "ticket_id"],
    "vulnerability_scan": ["target_url", "ticket_id"],
    "infected_host": ["infection_type", "ticket_id"],
    "reconnaissance": ["scan_type", "ticket_id"],
    "copyright": ["infringing_url", "ticket_id"],
    "cyberlocker": ["infringing_url", "hosting_service", "ticket_id"],
    "link_site": ["infringing_url", "site_name", "ticket_id"],
    "p2p": ["p2p_protocol", "ticket_id"],
    "usenet": ["newsgroup", "ticket_id"],
    "ugc_platform": ["infringing_url", "platform_name", "ticket_id"],
    "cve": ["cve_id", "ticket_id"],
    "misconfiguration": ["service", "ticket_id"],
    "open_service": ["service", "ticket_id"],
    "botnet": ["ticket_id"],
    "compromised_server": ["ticket_id"],
    "blocklist": ["blocklist_name", "ticket_id"],
    "threat_intelligence": ["threat_type", "ticket_id"],
}


def query_urlscan(target: str) -> dict:
    """Získání dat z urlscan.io pro URL nebo IP."""
    api_key = os.getenv("URLSCAN_API_KEY", "").strip()
    if not api_key:
        print("Varování: URLSCAN_API_KEY není nastavena v .env", file=sys.stderr)
        return {}
    
    result = {}
    
    try:
        scan_url = "https://urlscan.io/api/v1/scan/"
        payload = {
            "url": target,
            "visibility": "public"
        }
        headers = {
            "Content-Type": "application/json",
            "api-key": api_key
        }
        
        response = requests.post(scan_url, json=payload, headers=headers, timeout=30)
        response.raise_for_status()
        
        scan_result = response.json()
        result["scan_id"] = scan_result.get("uuid")
        result["scan_url"] = scan_result.get("url")
        result["result_url"] = scan_result.get("result")
        print(f"Urlscan scan started: {result['scan_id']}")
        
        # Čekání na výsledek (max 60 sekund)
        print("Čekám na urlscan.io výsledek...")
        result_check_url = f"https://urlscan.io/api/v1/result/{result['scan_id']}/"
        max_wait = 60
        waited = 0
        while waited < max_wait:
            time.sleep(5)
            waited += 5
            try:
                result_response = requests.get(result_check_url, headers=headers, timeout=30)
                if result_response.status_code == 200:
                    result_data = result_response.json()
                    result["page_title"] = result_data.get("page", {}).get("title", "")
                    result["final_url"] = result_data.get("page", {}).get("finalurl", "")
                    print(f"Urlscan výsledek dostupný po {waited}s")
                    break
                elif result_response.status_code in [403, 404]:
                    print(f"Čekám na urlscan.io... ({waited}s)")
                else:
                    print(f"Urlscan status: {result_response.status_code}")
                    break
            except requests.exceptions.RequestException as e:
                print(f"Varování: chyba při čekání na urlscan: {e}")
                break
        
    except requests.exceptions.RequestException as e:
        print(f"Varování: Urlscan scan selhal: {e}", file=sys.stderr)
    
    return result


def query_virustotal(target: str, target_type: str = "url") -> dict:
    """Získání dat z VirusTotal pro URL nebo hash."""
    api_key = os.getenv("VT_API_KEY", "").strip()
    if not api_key:
        print("Varování: VT_API_KEY není nastavena v .env", file=sys.stderr)
        return {}
    
    result = {}
    
    try:
        if target_type == "url":
            vt_url = "https://www.virustotal.com/api/v3/urls"
            data = {"url": target}
        else:
            # Pro hash
            return {}
        
        headers = {
            "x-apikey": api_key
        }
        
        response = requests.post(vt_url, data=data, headers=headers, timeout=30)
        response.raise_for_status()
        
        vt_result = response.json()
        result["id"] = vt_result.get("data", {}).get("id")
        result["result_url"] = f"https://www.virustotal.com/gui/url/{result.get('id', '')}"
        print(f"VirusTotal analysis started: {result.get('id')}")
        
    except requests.exceptions.RequestException as e:
        print(f"Varování: VirusTotal scan selhal: {e}", file=sys.stderr)
    
    return result


def get_hostname(target_url: str) -> str:
    """Extrakt hostname z URL."""
    parsed = urlparse(target_url if "://" in target_url else f"https://{target_url}")
    return parsed.hostname or target_url.split("//")[-1].split("/")[0]


def get_ip(hostname: str) -> str | None:
    """Získání IP adresy z hostname."""
    try:
        return socket.gethostbyname(hostname)
    except socket.gaierror:
        return None


def build_evidence_from_file(file_path: str, description: str = "Evidence") -> list:
    """Vytvoření evidence ze souboru s automatickou detekcí MIME typu."""
    path = Path(file_path)
    
    if not path.exists():
        print(f"Varování: soubor {file_path} neexistuje", file=sys.stderr)
        return []
    
    mime_map = {
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".gif": "image/gif",
        ".html": "text/html",
        ".htm": "text/html",
        ".txt": "text/plain",
        ".log": "text/plain",
        ".json": "application/json",
        ".eml": "message/rfc822",
        ".msg": "message/rfc822",
        ".pdf": "application/pdf",
        ".zip": "application/zip",
    }
    
    mime_type = mime_map.get(path.suffix.lower(), "application/octet-stream")
    
    with open(path, "rb") as f:
        raw_bytes = f.read()
    
    return [create_evidence(mime_type, raw_bytes, description=description, hash_algorithm="sha256")]


def build_evidence_from_base64(b64_data: str, mime_type: str, description: str = "Sample") -> list:
    """Vytvoření evidence z base64 řetězce."""
    try:
        sample_bytes = base64.b64decode(b64_data, validate=True)
        return [create_evidence(mime_type, sample_bytes, description=description, hash_algorithm="sha256")]
    except Exception as e:
        print(f"Chyba při dekódování base64: {e}", file=sys.stderr)
        return []


def list_supported_types() -> None:
    """Vypsání všech podporovaných typů."""
    print("Podporované XARF typy:")
    print("=" * 50)
    for category, types in XARF_TYPES.items():
        print(f"\n{category.upper()}:")
        for t in types:
            print(f"  - {t}")


def validate_config(config: dict) -> list[str]:
    """Validace konfiguračního JSON. Vrací seznam chyb."""
    errors = []
    
    if "category" not in config:
        errors.append("Chybí povinné pole: category")
    if "type" not in config:
        errors.append("Chybí povinné pole: type")
    
    if "category" in config and "type" in config:
        cat = config["category"]
        typ = config["type"]
        
        if cat not in XARF_TYPES:
            errors.append(f"Neznámá kategorie: {cat}")
        elif typ not in XARF_TYPES.get(cat, []):
            errors.append(f"Typ '{typ}' nepatří do kategorie '{cat}'")
        
        required = TYPE_REQUIRED_FIELDS.get(typ, [])
        for field in required:
            if field not in config and field not in config.get("type_specific", {}):
                errors.append(f"Typ '{typ}' vyžaduje pole: {field}")
    
    return errors


def build_report_from_config(config: dict) -> dict:
    """Sestavení parametrů pro create_report z konfigurace."""
    
    category = config.get("category", "content")
    report_type = config.get("type", "phishing")
    
    kwargs = {
        "category": category,
        "type": report_type,
    }
    
    # Source identifier
    if "source_identifier" in config:
        kwargs["source_identifier"] = config["source_identifier"]
    elif "url" in config:
        hostname = get_hostname(config["url"])
        kwargs["source_identifier"] = config.get("source_ip") or get_ip(hostname) or hostname
    
    # URL
    if "url" in config:
        kwargs["url"] = config["url"]
    
    # Reporter a sender
    reporter = config.get("reporter", {})
    if reporter:
        kwargs["reporter"] = reporter
    else:
        ticket_id = config.get("ticket_id", "")
        contact = f"abuse+{ticket_id}@csirt.cz" if ticket_id else "abuse@csirt.cz"
        kwargs["reporter"] = {
            "org": config.get("org_name", "CSIRT.CZ"),
            "contact": contact,
            "domain": config.get("org_domain", "csirt.cz"),
        }
    
    if "sender" not in config:
        kwargs["sender"] = kwargs["reporter"].copy()
    else:
        kwargs["sender"] = config["sender"]
    
    # Evidence source
    kwargs["evidence_source"] = config.get("evidence_source", f"{report_type} report")
    
    # Description - default "<Type> reported by CSIRT.CZ" pokud není zadána
    if "description" in config and config["description"]:
        kwargs["description"] = config["description"]
    else:
        kwargs["description"] = f"{report_type.title()} reported by CSIRT.CZ"
    
    # Automatické API dotazy pro phishing a malware
    target = config.get("url", "")
    if target and report_type == "phishing" and config.get("urlscan"):
        urlscan_result = query_urlscan(target)
        if urlscan_result:
            result_url = urlscan_result.get("result_url", "")
            if result_url:
                # Přidat proof do description
                current_desc = kwargs.get("description", f"{report_type.title()} reported by CSIRT.CZ")
                kwargs["description"] = f"{current_desc} | Proof: {result_url}"
    
    if target and report_type == "malware":
        vt_result = query_virustotal(target, "url")
        if vt_result:
            kwargs["virustotal_link"] = f"https://www.virustotal.com/gui/url/{vt_result.get('id', '')}"
    
    # Evidence
    evidence_list = []
    
    for ev in config.get("evidence", []):
        ev_path = ev.get("path", "")
        ev_desc = ev.get("description", "Evidence")
        
        if ev_path:
            evidence = build_evidence_from_file(ev_path, ev_desc)
            evidence_list.extend(evidence)
    
    if "screenshot_path" in config and config["screenshot_path"]:
        evidence = build_evidence_from_file(config["screenshot_path"], "Screenshot")
        evidence_list.extend(evidence)
    
    if "malware_sample" in config and config["malware_sample"]:
        evidence = build_evidence_from_base64(
            config["malware_sample"], 
            "application/octet-stream", 
            "Malware sample"
        )
        evidence_list.extend(evidence)
    
    if "email_path" in config and config["email_path"]:
        evidence = build_evidence_from_file(config["email_path"], "Original email")
        evidence_list.extend(evidence)
    
    if evidence_list:
        kwargs["evidence"] = evidence_list
    
    # Type-specific fields
    type_specific = config.get("type_specific", {})
    for key, value in type_specific.items():
        kwargs[key] = value
    
    # Přímá pole z config
    direct_fields = ["url", "domain", "target_brand", "cloned_site", "infringement_type", "legitimate_site",
                     "classification", "detection_method", "exploitation_type", "data_types",
                     "exposure_method", "fraud_type", "compromise_type", "registration_date",
                     "suspicious_indicators", "protocol", "smtp_from", "subject", "message_count",
                     "target_port", "attack_type", "target_url", "infection_type", "scan_type",
                     "infringing_url", "hosting_service", "site_name", "p2p_protocol", "newsgroup",
                     "platform_name", "cve_id", "service", "blocklist_name", "threat_type",
                     "malware_family", "file_hash", "lure_type", "credential_fields", "submission_url",
                     "virustotal_link"]
    
    for field in direct_fields:
        if field in config and field not in kwargs:
            kwargs[field] = config[field]
    
    return kwargs


def generate_output_filename(report_type: str, name: str, ticket_id: str = None) -> str:
    """Generování výstupního názvu souboru."""
    safe_name = re.sub(r"[^a-zA-Z0-9.-]", "-", name).strip("-")[:50]
    
    if ticket_id:
        return f"{ticket_id}-{safe_name}.xarf.json"
    return f"unknown-{safe_name}.xarf.json"


def main():
    parser = argparse.ArgumentParser(
        description="Univerzální XARF report generátor",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Příklady použití:

# Phishing (povinné: -t, -u, -s, --ticket_id):
python create_xarf.py -t phishing -u "https://phishing.com/login" -s screenshot.png --ticket_id "2026121628000311"

# Phishing s volitelnými poli:
python create_xarf.py -t phishing -u "https://phishing.com/login" -s screenshot.png --ticket_id "2026121628000311" --target_brand "Fio banka" --cloned_site "https://www.fio.cz" --lure_type "account_suspension"

# Malware (povinné: -t, -u, --ticket_id):
python create_xarf.py -t malware -u "https://malware.com/payload.exe" --ticket_id "2026121628000312"

# Spam (povinné: -t, --email_header, --ticket_id):
python create_xarf.py -t spam --email_header email.eml --ticket_id "2026121628000313"

# Phishing s JSON konfigurací:
python create_xarf.py --config phishing_report.json

# Výpis všech podporovaných typů:
python create_xarf.py --list-types

Podporované kategorie a typy:
  messaging: spam, bulk_messaging
  connection: login_attack, port_scan, ddos, scraping, sql_injection, vulnerability_scan, infected_host, reconnaissance
  content: phishing, malware, fraud, csam, csem, exposed_data, brand_infringement, suspicious_registration, remote_compromise
  copyright: copyright, cyberlocker, link_site, p2p, usenet, ugc_platform
  vulnerability: cve, misconfiguration, open_service
  infrastructure: botnet, compromised_server
  reputation: blocklist, threat_intelligence
"""
    )
    
    # JSON konfigurace
    parser.add_argument("--config", "-f", help="Cesta k JSON konfiguračnímu souboru")
    parser.add_argument("--validate-only", action="store_true", 
                       help="Pouze validovat konfiguraci bez generování reportu")
    
    # Výpis typů
    parser.add_argument("--list-types", action="store_true",
                       help="Vypsat všechny podporované typy")
    
    # Povinné argumenty
    parser.add_argument("-t", "--type", help="Typ reportu (phishing, malware, ...)")
    parser.add_argument("-u", "--url", help="URL incidentu")
    
    # Volitelné argumenty
    parser.add_argument("-c", "--category", default="content", help="Kategorie reportu (default: content)")
    parser.add_argument("-i", "--source_identifier", help="Source identifier (IP nebo doména)")
    parser.add_argument("--ticket_id", help="ID tiketa pro kontakt (použije se v abuse+{ticket_id}@csirt.cz)")
    parser.add_argument("--org", default="CSIRT.CZ", help="Název organizace")
    parser.add_argument("--domain", default="csirt.cz", help="Doména organizace")
    
    # Doporučená pole
    parser.add_argument("--description", help="Popis incidentu (default: '<type> reported by CSIRT.CZ')")
    parser.add_argument("--evidence_source", help="Zdroj evidence (např. manual_analysis)")
    
    # Evidence
    parser.add_argument("-s", "--screenshot", help="Cesta k screenshotu (povinné pro phishing)")
    parser.add_argument("--urlscan", action="store_true", help="Spustit urlscan.io dotaz")
    parser.add_argument("-m", "--malware_sample", help="Malware sample v base64")
    parser.add_argument("-e", "--evidence", action="append", help="Cesta k evidenčnímu souboru")
    parser.add_argument("--email_header", help="Cesta k email hlavičce (povinné pro spam)")
    
    # Phishing specific
    parser.add_argument("--target_brand", help="Cílová značka (např. Fio banka)")
    parser.add_argument("--cloned_site", help="Klonovaný web (např. https://www.fio.cz)")
    parser.add_argument("--lure_type", help="Typ lákadla (např. account_suspension)")
    parser.add_argument("--credential_fields", help="Formulářová pole (comma-separated, např. username,password,token)")
    parser.add_argument("--submission_url", help="URL kam se data odesílají")
    
    # Malware specific
    parser.add_argument("--malware_family", help="Rodina malwaru")
    parser.add_argument("--file_hash", help="Hash souboru")
    
    # Connection specific
    parser.add_argument("--target_port", type=int, help="Cílový port")
    parser.add_argument("--attack_type", help="Typ útoku")
    parser.add_argument("--infection_type", help="Typ infekce")
    parser.add_argument("--protocol", help="Protokol")
    
    args = parser.parse_args()
    
    # Výpis typů
    if args.list_types:
        list_supported_types()
        return
    
    config = {}
    
    # Načtení z JSON konfigurace
    if args.config:
        try:
            with open(args.config, "r", encoding="utf-8") as f:
                config = json.load(f)
        except FileNotFoundError:
            print(f"Chyba: soubor {args.config} nenalezen", file=sys.stderr)
            sys.exit(1)
        except json.JSONDecodeError as e:
            print(f"Chyba: neplatný JSON v {args.config}: {e}", file=sys.stderr)
            sys.exit(1)
        
        # Přepsat CLI argumenty pokud jsou zadány
        if args.type:
            config["type"] = args.type
        if args.category:
            config["category"] = args.category
        if args.url:
            config["url"] = args.url
        if args.source_identifier:
            config["source_identifier"] = args.source_identifier
    else:
        # Sestavení konfigurace z CLI argumentů
        if not args.type:
            print("Chyba: musíte zadat typ reportu (-t nebo --config)", file=sys.stderr)
            sys.exit(1)
        
        config = {
            "category": args.category,
            "type": args.type,
        }
        
        if args.url:
            config["url"] = args.url
        if args.source_identifier:
            config["source_identifier"] = args.source_identifier
        if args.ticket_id:
            config["ticket_id"] = args.ticket_id
        if args.org:
            config["org_name"] = args.org
        if args.domain:
            config["org_domain"] = args.domain
        if args.description:
            config["description"] = args.description
        if args.evidence_source:
            config["evidence_source"] = args.evidence_source
        if args.screenshot:
            config["screenshot_path"] = args.screenshot
        if args.urlscan:
            config["urlscan"] = True
        if args.malware_sample:
            config["malware_sample"] = args.malware_sample
        if args.evidence:
            config["evidence"] = [{"path": e, "description": "Evidence"} for e in args.evidence]
        if args.email_header:
            config["email_path"] = args.email_header
        
        # Phishing specific
        if args.target_brand:
            config["target_brand"] = args.target_brand
        if args.cloned_site:
            config["cloned_site"] = args.cloned_site
        if args.lure_type:
            config["lure_type"] = args.lure_type
        if args.credential_fields:
            config["credential_fields"] = args.credential_fields.split(",")
        if args.submission_url:
            config["submission_url"] = args.submission_url
        
        # Malware specific
        if args.malware_family:
            config["malware_family"] = args.malware_family
        if args.file_hash:
            config["file_hash"] = args.file_hash
        
        # Connection specific
        if args.target_port:
            config["target_port"] = args.target_port
        if args.attack_type:
            config["attack_type"] = args.attack_type
        if args.infection_type:
            config["infection_type"] = args.infection_type
        if args.protocol:
            config["protocol"] = args.protocol
    
    # Validace
    errors = validate_config(config)
    if errors:
        print("Chyby validace:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        sys.exit(1)
    
    if args.validate_only:
        print("Konfigurace je platná.")
        return
    
    # Sestavení reportu
    try:
        report_kwargs = build_report_from_config(config)
    except Exception as e:
        print(f"Chyba při sestavování reportu: {e}", file=sys.stderr)
        sys.exit(1)
    
    # Generování
    result = create_report(**report_kwargs)
    
    if result.errors:
        print("Chyby validace XARF:", file=sys.stderr)
        for err in result.errors:
            print(f"  [{err.field}] {err.message}", file=sys.stderr)
        sys.exit(1)
    
    if result.report is not None:
        payload = result.report.model_dump(by_alias=True, exclude_none=True)
        
        # Získání parametrů pro název souboru
        report_type = config.get("type", "unknown")
        source = report_kwargs.get("source_identifier", "unknown")
        # Získání jména z target_brand nebo ze source
        name = config.get("target_brand", "").lower().replace(" ", "-") or source
        ticket_id = config.get("ticket_id")
        
        # Vytvoření složky reports/<type>/
        reports_dir = Path(__file__).parent / "reports" / report_type
        reports_dir.mkdir(parents=True, exist_ok=True)
        
        output_filename = generate_output_filename(report_type, name, ticket_id)
        output_file = reports_dir / output_filename
        
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2)
        
        print(f"Report uložen do {output_file}")
    else:
        print("Chyba: report nebyl vytvořen", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
