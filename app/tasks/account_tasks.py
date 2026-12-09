import logging

from app.celery.app import celery_app
from app.services.user_manager import UserManager
from app.tasks.base_task import AsyncDatabaseTask

logger = logging.getLogger(__name__)


class SoftDeleteAccountTask(AsyncDatabaseTask):
    name = "auth.soft_delete_account"

    async def run_with_manager(self, user_manager: UserManager, user_id: int) -> None:
        user = await user_manager.get(user_id)

        if user is None or user.deleted_at is not None:
            return

        await user_manager.delete_account(user)
        logger.info(
            "Account %s soft-deleted successfully",
            user_id,
        )


celery_app.register_task(SoftDeleteAccountTask())
