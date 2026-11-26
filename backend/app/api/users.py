from fastapi import APIRouter, Depends

from app.core.dependencies import get_current_user
from app.core.permissions import require_roles
from app.models.user import User
from app.schemas.user import UserResponse

router = APIRouter(prefix="/users", tags=["Users"])


@router.get("/me", response_model=UserResponse)
def get_profile(
    current_user: User = Depends(get_current_user)
):
    return current_user


@router.get(
    "/analysts",
    response_model=list[UserResponse]
)
def get_analysts(
    current_user: User = Depends(
        require_roles("administrator")
    )
):
    return []