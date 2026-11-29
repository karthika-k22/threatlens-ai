"""Independent vectorizer for pre-extracted EMBER v2 JSON records."""

import numpy as np
from sklearn.feature_extraction import FeatureHasher

FEATURE_DIMENSION = 2381
FLOAT_DTYPE = np.float32


def _hash_strings(values, dimensions):
    values = [str(value) for value in values]

    if not values:
        return np.zeros(dimensions, dtype=FLOAT_DTYPE)

    hasher = FeatureHasher(
        n_features=dimensions,
        input_type="string",
    )

    return hasher.transform([values]).toarray()[0]


def _hash_pairs(values, dimensions):
    if not values:
        return np.zeros(dimensions, dtype=FLOAT_DTYPE)

    hasher = FeatureHasher(
        n_features=dimensions,
        input_type="pair",
    )

    return hasher.transform([values]).toarray()[0]


def _normalize(values):
    array = np.asarray(values, dtype=FLOAT_DTYPE)
    total = float(array.sum())

    if total <= 0:
        return np.zeros_like(array)

    return array / total


def vectorize_record(record):
    required = {
        "histogram",
        "byteentropy",
        "strings",
        "general",
        "header",
        "section",
        "imports",
        "exports",
        "datadirectories",
    }

    missing = required.difference(record)

    if missing:
        raise ValueError(
            f"Missing EMBER feature groups: {sorted(missing)}"
        )

    histogram = _normalize(record["histogram"])
    byteentropy = _normalize(record["byteentropy"])

    strings = record["strings"]

    printable_count = float(strings["printables"])
    divisor = printable_count if printable_count > 0 else 1.0

    string_features = np.hstack([
        strings["numstrings"],
        strings["avlength"],
        strings["printables"],
        np.asarray(
            strings["printabledist"],
            dtype=np.float64,
        ) / divisor,
        strings["entropy"],
        strings["paths"],
        strings["urls"],
        strings["registry"],
        strings["MZ"],
    ]).astype(FLOAT_DTYPE)

    general = record["general"]

    general_features = np.asarray([
        general["size"],
        general["vsize"],
        general["has_debug"],
        general["exports"],
        general["imports"],
        general["has_relocations"],
        general["has_resources"],
        general["has_signature"],
        general["has_tls"],
        general["symbols"],
    ], dtype=FLOAT_DTYPE)

    header = record["header"]
    coff = header["coff"]
    optional = header["optional"]

    header_features = np.hstack([
        coff["timestamp"],
        _hash_strings([coff["machine"]], 10),
        _hash_strings(coff["characteristics"], 10),
        _hash_strings([optional["subsystem"]], 10),
        _hash_strings(optional["dll_characteristics"], 10),
        _hash_strings([optional["magic"]], 10),
        optional["major_image_version"],
        optional["minor_image_version"],
        optional["major_linker_version"],
        optional["minor_linker_version"],
        optional["major_operating_system_version"],
        optional["minor_operating_system_version"],
        optional["major_subsystem_version"],
        optional["minor_subsystem_version"],
        optional["sizeof_code"],
        optional["sizeof_headers"],
        optional["sizeof_heap_commit"],
    ]).astype(FLOAT_DTYPE)

    section = record["section"]
    sections = section["sections"]

    section_general = np.asarray([
        len(sections),
        sum(1 for item in sections if item["size"] == 0),
        sum(1 for item in sections if item["name"] == ""),
        sum(
            1 for item in sections
            if "MEM_READ" in item["props"]
            and "MEM_EXECUTE" in item["props"]
        ),
        sum(
            1 for item in sections
            if "MEM_WRITE" in item["props"]
        ),
    ], dtype=FLOAT_DTYPE)

    section_sizes = [
        (item["name"], item["size"])
        for item in sections
    ]

    section_entropy = [
        (item["name"], item["entropy"])
        for item in sections
    ]

    section_vsize = [
        (item["name"], item["vsize"])
        for item in sections
    ]

    entry_characters = list(section["entry"])

    entry_properties = [
        prop
        for item in sections
        for prop in item["props"]
        if item["name"] == section["entry"]
    ]

    section_features = np.hstack([
        section_general,
        _hash_pairs(section_sizes, 50),
        _hash_pairs(section_entropy, 50),
        _hash_pairs(section_vsize, 50),
        _hash_strings(entry_characters, 50),
        _hash_strings(entry_properties, 50),
    ]).astype(FLOAT_DTYPE)

    imports = record["imports"]

    libraries = list({
        library.lower()
        for library in imports.keys()
    })

    imported_functions = [
        library.lower() + ":" + function
        for library, functions in imports.items()
        for function in functions
    ]

    import_features = np.hstack([
        _hash_strings(libraries, 256),
        _hash_strings(imported_functions, 1024),
    ]).astype(FLOAT_DTYPE)

    export_features = _hash_strings(
        record["exports"],
        128,
    ).astype(FLOAT_DTYPE)

    directories = record["datadirectories"]

    directory_features = np.zeros(
        30,
        dtype=FLOAT_DTYPE,
    )

    for index, item in enumerate(directories[:15]):
        directory_features[index * 2] = item["size"]
        directory_features[index * 2 + 1] = item["virtual_address"]

    groups = [
        ("histogram", histogram, 256),
        ("byteentropy", byteentropy, 256),
        ("strings", string_features, 104),
        ("general", general_features, 10),
        ("header", header_features, 62),
        ("section", section_features, 255),
        ("imports", import_features, 1280),
        ("exports", export_features, 128),
        ("datadirectories", directory_features, 30),
    ]

    for name, values, expected in groups:
        if values.size != expected:
            raise ValueError(
                f"{name}: expected {expected} features, got {values.size}."
            )

    vector = np.hstack([
        values
        for _, values, _ in groups
    ]).astype(FLOAT_DTYPE)

    if vector.size != FEATURE_DIMENSION:
        raise ValueError(
            f"Expected {FEATURE_DIMENSION} features, got {vector.size}."
        )

    if not np.isfinite(vector).all():
        raise ValueError(
            "Feature vector contains NaN or infinite values."
        )

    return vector