
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.core.database import get_db
from app.core.dependencies import get_current_user
from app.models.file_analysis import FileAnalysis
from app.models.user import User
from app.services.analysis_pipeline import analyze_file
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
        try:
            analysis_result = await run_in_threadpool(
                analyze_file,
                file_data["file_path"],
            )

            status = (
                "analyzed"
                if analysis_result.get("success")
                else "analysis_failed"
            )

        except Exception as exc:
            analysis_result = {
                "success": False,
                "error": f"Analysis failed: {type(exc).__name__}",
            }
            status = "analysis_failed"

        analysis = FileAnalysis(
            user_id=current_user.id,
            original_filename=file_data["original_filename"],
            stored_filename=file_data["stored_filename"],
            sha256=file_data["sha256"],
            file_size=file_data["file_size"],
            mime_type=file_data["mime_type"],
            status=status,
            analysis_result=analysis_result,
        )

        db.add(analysis)
        db.commit()
        db.refresh(analysis)

        pe_result = analysis_result.get("pe_analysis", {})
        string_result = analysis_result.get("string_analysis", {})
        yara_result = analysis_result.get("yara_analysis", {})
        ml_result = analysis_result.get("ml_analysis", {})

        return {
            "message": "File uploaded and processed.",
            "analysis_id": analysis.id,
            "filename": analysis.original_filename,
            "sha256": analysis.sha256,
            "file_size": analysis.file_size,
            "status": analysis.status,
            "analysis": {
                "success": analysis_result.get("success", False),
                "is_valid_pe": analysis_result.get(
                    "is_valid_pe", False
                ),
                "architecture": pe_result.get("architecture"),
                "number_of_sections": pe_result.get(
                    "number_of_sections"
                ),
                "imported_dll_count": pe_result.get(
                    "imported_dll_count", 0
                ),
                "imported_function_count": pe_result.get(
                    "imported_function_count", 0
                ),
                "string_count": string_result.get(
                    "string_count", 0
                ),
                "indicators": analysis_result.get(
                    "indicators", {}
                ),
                "yara_analysis": yara_result,
                "ml_analysis": ml_result,
            },
        }

    except Exception:
        db.rollback()

        Path(file_data["file_path"]).unlink(missing_ok=True)

        raise HTTPException(
            status_code=500,
            detail="File upload or database operation failed.",
        )
