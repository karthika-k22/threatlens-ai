
from pathlib import Path

import pefile


MAX_FILE_SIZE = 50 * 1024 * 1024
MAX_IMPORT_DLLS = 100
MAX_IMPORTS_PER_DLL = 100


def analyze_pe_file(file_path: str) -> dict:
    """Extract PE metadata and imported functions without execution."""

    path = Path(file_path)

    if not path.is_file():
        return {"is_valid_pe": False, "error": "File does not exist."}

    try:
        file_size = path.stat().st_size

        if file_size < 64:
            return {
                "is_valid_pe": False,
                "error": "File is too small to contain a PE image.",
            }

        if file_size > MAX_FILE_SIZE:
            return {
                "is_valid_pe": False,
                "error": "File exceeds the 50 MB analysis limit.",
            }

        pe = pefile.PE(str(path), fast_load=True)

        try:
            pe.parse_data_directories()

            machine_types = {
                0x014C: "x86",
                0x8664: "x64",
                0x01C0: "ARM",
                0xAA64: "ARM64",
            }

            sections = [
                {
                    "name": section.Name.rstrip(b"\x00").decode(
                        "ascii", errors="replace"
                    ),
                    "virtual_size": section.Misc_VirtualSize,
                    "raw_size": section.SizeOfRawData,
                    "entropy": round(section.get_entropy(), 3),
                    "characteristics": hex(section.Characteristics),
                }
                for section in pe.sections
            ]

            imports = []

            for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])[
                :MAX_IMPORT_DLLS
            ]:
                dll_name = (
                    entry.dll.decode("utf-8", errors="replace")
                    if entry.dll
                    else "Unknown"
                )

                functions = []

                for item in entry.imports[:MAX_IMPORTS_PER_DLL]:
                    function_name = (
                        item.name.decode("utf-8", errors="replace")
                        if item.name
                        else None
                    )

                    functions.append({
                        "name": function_name,
                        "ordinal": item.ordinal,
                    })

                imports.append({
                    "dll": dll_name,
                    "functions": functions,
                })

            return {
                "is_valid_pe": True,
                "filename": path.name,
                "file_size": file_size,
                "architecture": machine_types.get(
                    pe.FILE_HEADER.Machine, "Unknown"
                ),
                "machine_code": hex(pe.FILE_HEADER.Machine),
                "number_of_sections": pe.FILE_HEADER.NumberOfSections,
                "timestamp": pe.FILE_HEADER.TimeDateStamp,
                "entry_point": hex(
                    pe.OPTIONAL_HEADER.AddressOfEntryPoint
                ),
                "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
                "subsystem": pe.OPTIONAL_HEADER.Subsystem,
                "sections": sections,
                "imports": imports,
                "imported_dll_count": len(imports),
                "imported_function_count": sum(
                    len(item["functions"]) for item in imports
                ),
            }

        finally:
            pe.close()

    except (
        pefile.PEFormatError,
        OSError,
        ValueError,
        OverflowError,
    ) as exc:
        return {
            "is_valid_pe": False,
            "filename": path.name,
            "error": f"PE validation failed: {type(exc).__name__}",
        }
