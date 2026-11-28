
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


def is_valid_ipv4(candidate: str) -> bool:
    """Check whether a candidate is syntactically valid IPv4."""

    try:
        ipaddress.IPv4Address(candidate)
        return True
    except ipaddress.AddressValueError:
        return False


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
        }

    except OSError as exc:
        return {
            "success": False,
            "error": f"File reading failed: {type(exc).__name__}",
        }
