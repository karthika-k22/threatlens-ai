from pathlib import Path

import yara


RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
MAX_FILE_SIZE = 50 * 1024 * 1024
SCAN_TIMEOUT_SECONDS = 10


def analyze_yara(file_path: str) -> dict:
    """
    Scan a file against local YARA rules.
    The file is never executed.
    """

    path = Path(file_path)

    if not path.is_file():
        return {
            "success": False,
            "error": "File does not exist.",
            "matches": [],
        }

    try:
        file_size = path.stat().st_size

        if file_size == 0:
            return {
                "success": False,
                "error": "File is empty.",
                "matches": [],
            }

        if file_size > MAX_FILE_SIZE:
            return {
                "success": False,
                "error": "File exceeds the YARA scan size limit.",
                "matches": [],
            }

        rule_files = sorted(RULES_DIR.glob("*.yar"))

        if not rule_files:
            return {
                "success": True,
                "rule_files_loaded": 0,
                "rules_loaded": 0,
                "matches": [],
                "match_count": 0,
                "message": "No YARA rule files found.",
            }

        rules = yara.compile(
            filepaths={
                f"ruleset_{index}": str(rule_file)
                for index, rule_file in enumerate(rule_files)
            }
        )

        raw_matches = rules.match(
            filepath=str(path),
            timeout=SCAN_TIMEOUT_SECONDS,
        )

        matches = []

        for match in raw_matches:
            matched_strings = []

            for string_match in match.strings:
                for instance in string_match.instances:
                    matched_strings.append({
                        "identifier": string_match.identifier,
                        "offset": instance.offset,
                        "data": instance.matched_data[:100].decode(
                            "utf-8",
                            errors="replace",
                        ),
                    })

            matches.append({
                "rule": match.rule,
                "namespace": match.namespace,
                "tags": list(match.tags),
                "metadata": dict(match.meta),
                "strings": matched_strings,
            })

        return {
            "success": True,
            "rule_files_loaded": len(rule_files),
            "rules_loaded": sum(1 for _ in rules),
            "matches": matches,
            "match_count": len(matches),
        }

    except yara.TimeoutError:
        return {
            "success": False,
            "error": "YARA scan timed out.",
            "matches": [],
        }

    except (yara.Error, OSError, ValueError) as exc:
        return {
            "success": False,
            "error": f"YARA analysis failed: {exc}",
            "matches": [],
        }