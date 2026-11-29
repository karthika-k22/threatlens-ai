"""Combined static malware analysis pipeline."""

from pathlib import Path

from app.services.pe_analyzer import analyze_pe_file
from app.services.string_extractor import extract_strings
from app.services.yara_analyzer import analyze_yara
from app.ml.predictor import predict_bytes


def analyze_file(file_path: str) -> dict:
    """
    Combine PE analysis, string extraction, YARA scanning,
    and EMBER machine-learning prediction.

    Uploaded files are read for static analysis only.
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
    yara_result = analyze_yara(str(path))

    ml_result = {
        "success": False,
        "error": "ML prediction was not performed.",
    }

    try:
        if pe_result.get("is_valid_pe", False):
            with path.open("rb") as file:
                file_bytes = file.read(50 * 1024 * 1024 + 1)

            if len(file_bytes) > 50 * 1024 * 1024:
                raise ValueError(
                    "File exceeds the 50 MB ML analysis limit."
                )

            ml_result = {
                "success": True,
                **predict_bytes(file_bytes),
            }
        else:
            ml_result = {
                "success": False,
                "error": "ML prediction requires a valid PE file.",
            }

    except Exception as exc:
        ml_result = {
            "success": False,
            "error": str(exc),
        }

    if not string_result.get("success"):
        return {
            "success": False,
            "filename": path.name,
            "pe_analysis": pe_result,
            "string_analysis": string_result,
            "yara_analysis": yara_result,
            "ml_analysis": ml_result,
        }

    return {
        "success": True,
        "filename": path.name,
        "file_size": string_result["file_size"],
        "is_valid_pe": pe_result.get("is_valid_pe", False),
        "pe_analysis": pe_result,
        "string_analysis": string_result,
        "yara_analysis": yara_result,
        "ml_analysis": ml_result,
        "indicators": {
            "urls": string_result.get("urls", []),
            "ip_addresses": string_result.get("ip_addresses", []),
            "ip_details": string_result.get("ip_details", []),
        },
    }