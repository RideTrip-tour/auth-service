from unittest.mock import AsyncMock

import pytest

from app.celery.app import celery_app
from app.tasks.account_tasks import SoftDeleteAccountTask


@pytest.fixture
def soft_delete_account_task():
    return SoftDeleteAccountTask()


@pytest.fixture
def task():
    return celery_app.register_task(SoftDeleteAccountTask())


@pytest.fixture
def user_manager():
    return AsyncMock()


@pytest.mark.asyncio
async def test_soft_delete_account_success(
    soft_delete_account_task,
    user_manager,
    user,
):
    """Успешное удаление существующего пользователя."""
    user_manager.get.return_value = user

    await soft_delete_account_task.run_with_manager(
        user_manager=user_manager,
        user_id=user.id,
    )

    user_manager.get.assert_awaited_once_with(user.id)
    user_manager.delete_account.assert_awaited_once_with(user)


@pytest.mark.asyncio
async def test_soft_delete_account_user_not_found(
    soft_delete_account_task,
    user_manager,
):
    """Пользователь не найден — удаление не выполняется."""
    user_manager.get.return_value = None

    await soft_delete_account_task.run_with_manager(
        user_manager=user_manager,
        user_id=123,
    )

    user_manager.get.assert_awaited_once_with(123)
    user_manager.delete_account.assert_not_awaited()


@pytest.mark.asyncio
async def test_soft_delete_account_already_deleted(
    soft_delete_account_task,
    user_manager,
    user,
):
    """Повторное удаление уже удалённого пользователя."""
    user.deleted_at = object()
    user_manager.get.return_value = user

    await soft_delete_account_task.run_with_manager(
        user_manager=user_manager,
        user_id=user.id,
    )

    user_manager.get.assert_awaited_once_with(user.id)
    user_manager.delete_account.assert_not_awaited()
