
"""Extract EMBER v2-compatible features from PE files."""

import re

import lief
import numpy as np

from app.ml.ember_vectorizer import vectorize_record


PRINTABLE = re.compile(rb"[\x20-\x7f]{5,}")
PATH_PATTERN = re.compile(rb"c:\\", re.IGNORECASE)
URL_PATTERN = re.compile(rb"https?://", re.IGNORECASE)
REGISTRY_PATTERN = re.compile(rb"HKEY_")

MAX_FILE_SIZE = 50 * 1024 * 1024


def _enum_name(value):
    return str(value).split(".")[-1]


def _dll_characteristic_names(binary):
    enum = lief.PE.OptionalHeader.DLL_CHARACTERISTICS
    mapping = {
        int(getattr(enum, name)): name
        for name in dir(enum)
        if name.isupper()
    }

    return [
        mapping[int(value)]
        for value in binary.optional_header.dll_characteristics_lists
        if int(value) in mapping
    ]


def _entropy(values):
    if not values:
        return 0.0

    counts = np.bincount(
        np.frombuffer(values, dtype=np.uint8),
        minlength=256,
    ).astype(np.float32)

    probabilities = counts[counts > 0] / len(values)

    return float(
        -np.sum(probabilities * np.log2(probabilities))
    )


def _byte_histogram(bytez):
    counts = np.bincount(
        np.frombuffer(bytez, dtype=np.uint8),
        minlength=256,
    ).astype(np.float32)

    return (counts / max(len(bytez), 1)).tolist()


def _entropy_bin_counts(block):
    """Match the official EMBER v2 entropy-bin calculation."""

    window = 2048

    counts = np.bincount(
        np.frombuffer(block, dtype=np.uint8) >> 4,
        minlength=16,
    )

    probabilities = counts.astype(np.float32) / window
    nonzero = np.where(counts)[0]

    entropy = np.sum(
        -probabilities[nonzero] * np.log2(probabilities[nonzero])
    ) * 2

    entropy_bin = int(entropy * 2)

    if entropy_bin == 16:
        entropy_bin = 15

    return entropy_bin, counts


def _byte_entropy_histogram(bytez):
    window = 2048
    step = 1024
    result = np.zeros((16, 16), dtype=np.int64)

    data = np.frombuffer(bytez, dtype=np.uint8)

    if len(data) < window:
        blocks = [data]
    else:
        shape = (
            data.shape[0] - window + 1,
            window,
        )

        strides = data.strides + (data.strides[-1],)

        blocks = np.lib.stride_tricks.as_strided(
            data,
            shape=shape,
            strides=strides,
        )[::step, :]

    for block in blocks:
        entropy_bin, counts = _entropy_bin_counts(block)
        result[entropy_bin, :] += counts

    total = result.sum()

    if total:
        result = result.astype(np.float32) / total
    else:
        result = result.astype(np.float32)

    return result.flatten().tolist()


def _string_features(bytez):
    strings = PRINTABLE.findall(bytez)

    if strings:
        lengths = [len(value) for value in strings]
        printable_bytes = b"".join(strings)

        distribution = np.bincount(
            np.frombuffer(printable_bytes, dtype=np.uint8) - 0x20,
            minlength=96,
        )

        printable_count = int(distribution.sum())
        distribution = distribution.astype(np.float32)

        entropy = _entropy(printable_bytes)
        average_length = float(np.mean(lengths))
    else:
        distribution = np.zeros(96, dtype=np.float32)
        printable_count = 0
        entropy = 0.0
        average_length = 0.0

    return {
        "numstrings": len(strings),
        "avlength": average_length,
        "printabledist": distribution.tolist(),
        "printables": printable_count,
        "entropy": entropy,
        "paths": len(PATH_PATTERN.findall(bytez)),
        "urls": len(URL_PATTERN.findall(bytez)),
        "registry": len(REGISTRY_PATTERN.findall(bytez)),
        "MZ": bytez.count(b"MZ"),
    }


def _section_features(binary):
    if binary is None:
        return {"entry": "", "sections": []}

    sections = []

    for section in binary.sections:
        sections.append({
            "name": section.name,
            "size": int(section.size),
            "entropy": float(section.entropy),
            "vsize": int(section.virtual_size),
            "props": [
                _enum_name(value)
                for value in section.characteristics_lists
            ],
        })

    entry_name = ""

    try:
        rva = binary.entrypoint - binary.optional_header.imagebase
        entry_section = binary.section_from_rva(rva)

        if entry_section is not None:
            entry_name = entry_section.name

    except (AttributeError, RuntimeError, ValueError):
        pass

    if not entry_name:
        for section in sections:
            if "MEM_EXECUTE" in section["props"]:
                entry_name = section["name"]
                break

    return {
        "entry": entry_name,
        "sections": sections,
    }


def _import_features(binary):
    result = {}

    if binary is None:
        return result

    for library in binary.imports:
        functions = []

        for entry in library.entries:
            if entry.is_ordinal:
                functions.append("ordinal" + str(entry.ordinal))
            else:
                functions.append((entry.name or "")[:10000])

        result[library.name] = functions

    return result


def _export_features(binary):
    if binary is None or not binary.has_exports:
        return []

    return [
        (entry.name or "")[:10000]
        for entry in binary.get_export().entries
    ]


def _data_directories(binary):
    if binary is None:
        return []

    return [
        {
            "name": _enum_name(item.type),
            "size": int(item.size),
            "virtual_address": int(item.rva),
        }
        for index, item in enumerate(binary.data_directories)
        if index < 15
    ]


def _header_features(binary):
    if binary is None:
        return {
            "coff": {
                "timestamp": 0,
                "machine": "",
                "characteristics": [],
            },
            "optional": {
                "subsystem": "",
                "dll_characteristics": [],
                "magic": "",
                "major_image_version": 0,
                "minor_image_version": 0,
                "major_linker_version": 0,
                "minor_linker_version": 0,
                "major_operating_system_version": 0,
                "minor_operating_system_version": 0,
                "major_subsystem_version": 0,
                "minor_subsystem_version": 0,
                "sizeof_code": 0,
                "sizeof_headers": 0,
                "sizeof_heap_commit": 0,
            },
        }

    header = binary.header
    optional = binary.optional_header

    return {
        "coff": {
            "timestamp": int(header.time_date_stamps),
            "machine": _enum_name(header.machine),
            "characteristics": [
                _enum_name(value)
                for value in header.characteristics_list
            ],
        },
        "optional": {
            "subsystem": _enum_name(optional.subsystem),
            "dll_characteristics": _dll_characteristic_names(binary),
            "magic": _enum_name(optional.magic),
            "major_image_version": int(optional.major_image_version),
            "minor_image_version": int(optional.minor_image_version),
            "major_linker_version": int(optional.major_linker_version),
            "minor_linker_version": int(optional.minor_linker_version),
            "major_operating_system_version": int(optional.major_operating_system_version),
            "minor_operating_system_version": int(optional.minor_operating_system_version),
            "major_subsystem_version": int(optional.major_subsystem_version),
            "minor_subsystem_version": int(optional.minor_subsystem_version),
            "sizeof_code": int(optional.sizeof_code),
            "sizeof_headers": int(optional.sizeof_headers),
            "sizeof_heap_commit": int(optional.sizeof_heap_commit),
        },
    }


def _general_features(bytez, binary):
    if binary is None:
        return {
            "size": len(bytez),
            "vsize": 0,
            "has_debug": 0,
            "exports": 0,
            "imports": 0,
            "has_relocations": 0,
            "has_resources": 0,
            "has_signature": 0,
            "has_tls": 0,
            "symbols": 0,
        }

    return {
        "size": len(bytez),
        "vsize": int(binary.virtual_size),
        "has_debug": int(binary.has_debug),
        "exports": len(_export_features(binary)),
        "imports": len(binary.imported_functions),
        "has_relocations": int(binary.has_relocations),
        "has_resources": int(binary.has_resources),
        "has_signature": int(binary.has_signatures),
        "has_tls": int(binary.has_tls),
        "symbols": len(binary.symbols),
    }


def extract_raw_features(bytez):
    if not isinstance(bytez, bytes) or not bytez:
        raise ValueError("Input must be non-empty file bytes.")

    if len(bytez) > MAX_FILE_SIZE:
        raise ValueError("File exceeds the 50 MB analysis limit.")

    try:
        binary = lief.PE.parse(list(bytez))
    except (RuntimeError, ValueError):
        binary = None

    return {
        "histogram": _byte_histogram(bytez),
        "byteentropy": _byte_entropy_histogram(bytez),
        "strings": _string_features(bytez),
        "general": _general_features(bytez, binary),
        "header": _header_features(binary),
        "section": _section_features(binary),
        "imports": _import_features(binary),
        "exports": _export_features(binary),
        "datadirectories": _data_directories(binary),
    }


def extract_feature_vector(bytez):
    record = extract_raw_features(bytez)
    vector = vectorize_record(record)

    if vector.shape != (2381,):
        raise ValueError("Unexpected EMBER feature-vector dimensions.")

    if not np.isfinite(vector).all():
        raise ValueError("Extracted features contain invalid values.")

    return vector
