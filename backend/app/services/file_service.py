
import hashlib
import uuid
from pathlib import Path, PurePosixPath

from fastapi import HTTPException, UploadFile


UPLOAD_DIR = Path("data/uploads")
MAX_FILE_SIZE = 50 * 1024 * 1024  # 50 MB

ALLOWED_EXTENSIONS = {
    ".exe",
    ".dll",
    ".sys",
    ".scr",
    ".ocx",
}


async def save_uploaded_file(upload_file: UploadFile) -> dict:
    if not upload_file.filename:
        raise HTTPException(
            status_code=400,
            detail="No filename provided.",
        )

    safe_original_name = PurePosixPath(
        upload_file.filename.replace("\\", "/")
    ).name

    extension = Path(safe_original_name).suffix.lower()

    if extension not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail="Unsupported file type. Upload a supported PE file.",
        )

    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

    stored_filename = f"{uuid.uuid4().hex}{extension}"
    file_path = UPLOAD_DIR / stored_filename

    sha256_hash = hashlib.sha256()
    total_size = 0

    try:
        with file_path.open("xb") as destination:
            while True:
                chunk = await upload_file.read(1024 * 1024)

                if not chunk:
                    break

                total_size += len(chunk)

                if total_size > MAX_FILE_SIZE:
                    raise HTTPException(
                        status_code=413,
                        detail="File exceeds the 50 MB upload limit.",
                    )

                sha256_hash.update(chunk)
                destination.write(chunk)

        if total_size == 0:
            raise HTTPException(
                status_code=400,
                detail="Empty files cannot be uploaded.",
            )

        return {
            "original_filename": safe_original_name,
            "stored_filename": stored_filename,
            "file_path": str(file_path),
            "sha256": sha256_hash.hexdigest(),
            "file_size": total_size,
            "mime_type": upload_file.content_type,
        }

    except Exception:
        file_path.unlink(missing_ok=True)
        raise

    finally:
        await upload_file.close()
