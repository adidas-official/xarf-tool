import argparse
import base64
import json
import re
import socket
from urllib.parse import urlparse
from xarf import create_evidence, create_report

parser = argparse.ArgumentParser(description="Create XARF report")
parser.add_argument("-u", "--url", help="URL of the incident target", required=True)
parser.add_argument("-s", "--screenshot_path", help="Path to the screenshot file", required=False)
parser.add_argument("-m", "--malware_sample", help="Malware sample encoded in base64", required=False)
parser.add_argument("-t", "--ticket_id", help="Ticket ID for the report", required=False)
parser.add_argument("-y", "--type", help="Type of the report (e.g. phishing, malware)", required=True)
parser.add_argument("-c", "--category", help="Category of the report", default="content")
args = parser.parse_args()


def get_hostname(target_url: str) -> str:
    parsed = urlparse(target_url if "://" in target_url else f"https://{target_url}")
    return parsed.hostname or target_url.split("//")[-1].split("/")[0]


def get_ip(hostname: str) -> str:
    return socket.gethostbyname(hostname)


def build_evidence(report_type: str, screenshot_path: str | None, malware_sample_b64: str | None) -> list:
    if report_type == "phishing" and screenshot_path:
        with open(screenshot_path, "rb") as f:
            raw_bytes = f.read()
        return [
            create_evidence(
                "image/png",
                raw_bytes,
                description="Screenshot",
                hash_algorithm="sha256",
            )
        ]

    if report_type == "malware" and malware_sample_b64:
        sample_bytes = base64.b64decode(malware_sample_b64, validate=True)
        return [
            create_evidence(
                "application/octet-stream",
                sample_bytes,
                description="Malware sample",
                hash_algorithm="sha256",
            )
        ]

    return []


hostname = get_hostname(args.url)
source_ip = get_ip(hostname)
evidence_list = build_evidence(args.type, args.screenshot_path, args.malware_sample)

contact = f"abuse+{args.ticket_id}@csirt.cz" if args.ticket_id else "abuse@csirt.cz"

report_kwargs = {
    "category": args.category,
    "type": args.type,
    "source_identifier": source_ip,
    "url": args.url,
    "evidence_source": f"{args.type} report",
    "reporter": {
        "org": "CSIRT.CZ",
        "contact": contact,
        "domain": "csirt.cz",
    },
    "sender": {
        "org": "CSIRT.CZ",
        "contact": contact,
        "domain": "csirt.cz",
    },
}

if evidence_list:
    report_kwargs["evidence"] = evidence_list

result = create_report(**report_kwargs)

if not result.errors and result.report is not None:
    payload = result.report.model_dump(by_alias=True, exclude_none=True)
    safe_hostname = re.sub(r"[^a-zA-Z0-9.-]", "-", hostname).strip("-")
    safe_type = re.sub(r"[^a-zA-Z0-9_-]", "-", args.type)
    output_filename = f"{safe_type}-{safe_hostname}.xarf.json"

    with open(output_filename, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    print(f"Report uložen do {output_filename}")
else:
    for err in result.errors:
        print(f"Chyba validace [{err.field}]: {err.message}")