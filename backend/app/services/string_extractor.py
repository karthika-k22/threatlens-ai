
import ipaddress
import re
from pathlib import Path


MAX_FILE_SIZE = 50 * 1024 * 1024
MAX_ANALYSIS_BYTES = 10 * 1024 * 1024
MAX_STRINGS = 5000
MAX_STRING_LENGTH = 500
MIN_STRING_LENGTH = 4

ASCII_PATTERN = re.compile(rb"[\x20-\x7E]{4,500}")

UNICODE_PATTERN = re.compile(
    rb"(?:[\x20-\x7E]\x00){4,500}"
)

URL_PATTERN = re.compile(
    r"https?://[^\s\"'<>]{1,500}",
    re.IGNORECASE,
)

IP_PATTERN = re.compile(
    r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"
)

VERSION_CONTEXT_PATTERN = re.compile(
    r'\b(?:version|productversion|fileversion|'
    r'assemblyversion)\s*=\s*["\']?'
    r'\s*$',
    re.IGNORECASE,
)


def get_ip_classification(candidate: str) -> dict:
    """Return network-scope properties for a valid IPv4 address."""

    try:
        address = ipaddress.IPv4Address(candidate)
    except ipaddress.AddressValueError:
        return {
            "valid": False,
            "classification": "invalid",
        }

    if address.is_loopback:
        classification = "loopback"
    elif address.is_link_local:
        classification = "link_local"
    elif address.is_private:
        classification = "private"
    elif address.is_reserved:
        classification = "reserved"
    elif address.is_global:
        classification = "global"
    else:
        classification = "special_use"

    return {
        "valid": True,
        "classification": classification,
        "is_private": address.is_private,
        "is_global": address.is_global,
        "is_loopback": address.is_loopback,
        "is_reserved": address.is_reserved,
        "is_link_local": address.is_link_local,
    }


def is_valid_ipv4(candidate: str) -> bool:
    """Check whether a candidate is syntactically valid IPv4."""

    return get_ip_classification(candidate)["valid"]


def classify_ip_context(candidate: str, contexts: list[str]) -> dict:
    """Identify likely version values without discarding IP candidates."""

    version_contexts = []

    for value in contexts:
        for match in IP_PATTERN.finditer(value):
            if match.group() != candidate:
                continue

            prefix = value[:match.start()]

            if VERSION_CONTEXT_PATTERN.search(prefix):
                version_contexts.append(value)
                break

    if version_contexts:
        return {
            "context_type": "version_value",
            "is_likely_network_indicator": False,
            "context_confidence": "high",
        }

    return {
        "context_type": "unclassified",
        "is_likely_network_indicator": None,
        "context_confidence": "low",
    }


def extract_strings(file_path: str) -> dict:
    """Extract bounded ASCII and UTF-16LE strings without execution."""

    path = Path(file_path)

    if not path.is_file():
        return {"success": False, "error": "File does not exist."}

    try:
        file_size = path.stat().st_size

        if file_size > MAX_FILE_SIZE:
            return {
                "success": False,
                "error": "File exceeds the 50 MB analysis limit.",
            }

        with path.open("rb") as file:
            data = file.read(MAX_ANALYSIS_BYTES)

        strings = []
        seen = set()

        for pattern, encoding in (
            (ASCII_PATTERN, "ascii"),
            (UNICODE_PATTERN, "utf-16le"),
        ):
            for match in pattern.finditer(data):
                value = match.group().decode(
                    encoding,
                    errors="replace",
                )[:MAX_STRING_LENGTH]

                if value not in seen:
                    seen.add(value)
                    strings.append(value)

                if len(strings) >= MAX_STRINGS:
                    break

            if len(strings) >= MAX_STRINGS:
                break

        urls = sorted({
            match
            for value in strings
            for match in URL_PATTERN.findall(value)
        })

        ip_addresses = sorted({
            candidate
            for value in strings
            for candidate in IP_PATTERN.findall(value)
            if is_valid_ipv4(candidate)
        })

        ip_details = []

        for candidate in ip_addresses:
            contexts = [
                value
                for value in strings
                if candidate in value
            ]

            ip_details.append({
                "ip": candidate,
                **get_ip_classification(candidate),
                **classify_ip_context(candidate, contexts),
                "contexts": contexts[:5],
            })

        return {
            "success": True,
            "filename": path.name,
            "file_size": file_size,
            "analyzed_bytes": len(data),
            "analysis_truncated": len(data) < file_size,
            "string_count": len(strings),
            "strings": strings,
            "urls": urls,
            "ip_addresses": ip_addresses,
            "ip_details": ip_details,
        }

    except OSError as exc:
        return {
            "success": False,
            "error": f"File reading failed: {type(exc).__name__}",
        }
