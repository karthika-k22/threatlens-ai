
from pathlib import Path

from app.services.pe_analyzer import analyze_pe_file
from app.services.string_extractor import extract_strings


def analyze_file(file_path: str) -> dict:
    """
    Combine static PE analysis and string extraction.

    No uploaded file is executed.
    """

    path = Path(file_path)

    if not path.is_file():
        return {
            "success": False,
            "error": "File does not exist.",
        }

    pe_result = analyze_pe_file(str(path))
    string_result = extract_strings(str(path))

    if not string_result.get("success"):
        return {
            "success": False,
            "filename": path.name,
            "pe_analysis": pe_result,
            "string_analysis": string_result,
        }

    return {
        "success": True,
        "filename": path.name,
        "file_size": string_result["file_size"],
        "is_valid_pe": pe_result.get("is_valid_pe", False),
        "pe_analysis": pe_result,
        "string_analysis": string_result,
        "indicators": {
            "urls": string_result.get("urls", []),
            "ip_addresses": string_result.get("ip_addresses", []),
            "ip_details": string_result.get("ip_details", []),
        },
    }
