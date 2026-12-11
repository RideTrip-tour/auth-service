from sqlalchemy.ext.asyncio import AsyncSession
from task_publisher.base_task import AsyncDatabaseTask as BaseAsyncDatabaseTask

from app.db.database import AsyncSessionLocalCelery
from app.db.models import OAuthAccount, User
from app.db.user_db import UserDatabase
from app.services.user_manager import UserManager


class AsyncDatabaseTask(BaseAsyncDatabaseTask):
    """Базовая задача auth-service для работы с пользователями."""

    session_factory = AsyncSessionLocalCelery

    async def run_async(
        self,
        db: AsyncSession,
        *args,
        **kwargs,
    ):
        user_manager = UserManager(
            UserDatabase(
                db,
                User,
                OAuthAccount,
            ),
        )

        return await self.run_with_manager(
            user_manager,
            *args,
            **kwargs,
        )

    async def run_with_manager(
        self,
        user_manager: UserManager,
        *args,
        **kwargs,
    ):
        raise NotImplementedError
