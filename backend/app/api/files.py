
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.dependencies import get_current_user
from app.models.file_analysis import FileAnalysis
from app.models.user import User
from app.services.file_service import save_uploaded_file


router = APIRouter(prefix="/files", tags=["File Analysis"])


@router.post("/upload")
async def upload_file(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    file_data = await save_uploaded_file(file)

    try:
        analysis = FileAnalysis(
            user_id=current_user.id,
            original_filename=file_data["original_filename"],
            stored_filename=file_data["stored_filename"],
            sha256=file_data["sha256"],
            file_size=file_data["file_size"],
            mime_type=file_data["mime_type"],
            status="uploaded",
        )

        db.add(analysis)
        db.commit()
        db.refresh(analysis)

        return {
            "message": "File uploaded successfully.",
            "analysis_id": analysis.id,
            "filename": analysis.original_filename,
            "sha256": analysis.sha256,
            "file_size": analysis.file_size,
            "status": analysis.status,
        }

    except Exception:
        db.rollback()

        Path(file_data["file_path"]).unlink(missing_ok=True)

        raise HTTPException(
            status_code=500,
            detail="File upload could not be saved.",
        )
