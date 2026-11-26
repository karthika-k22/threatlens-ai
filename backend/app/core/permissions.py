from fastapi import Depends, HTTPException, status

from app.core.dependencies import get_current_user


VALID_ROLES = {
    "security_analyst",
    "soc_member",
    "administrator",
    "researcher"
}


def require_roles(*allowed_roles: str):

    invalid_roles = set(allowed_roles) - VALID_ROLES

    if invalid_roles:
        raise ValueError(
            f"Invalid role configuration: {invalid_roles}"
        )

    def role_checker(
        current_user=Depends(get_current_user)
    ):
        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="You do not have permission to access this resource."
            )

        return current_user

    return role_checker