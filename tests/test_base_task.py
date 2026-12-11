from unittest.mock import AsyncMock, MagicMock, patch
from uuid import uuid4

import pytest

from app.celery.app import celery_app
from app.db.models import OAuthAccount, User
from app.tasks.base_task import AsyncDatabaseTask


class DummyTask(AsyncDatabaseTask):
    async def run_with_manager(self, user_manager, user_id: int):
        return user_id


@pytest.fixture
def task():
    task = DummyTask()
    task.name = f"test.dummy_task.{uuid4().hex}"
    return celery_app.register_task(task)


@pytest.fixture
def session_context():
    context = MagicMock()
    session = MagicMock()

    context.__aenter__ = AsyncMock(return_value=session)
    context.__aexit__ = AsyncMock(return_value=False)

    return context, session


@pytest.fixture
def task_patches(task, session_context):
    context, _ = session_context

    with (
        patch(
            "app.tasks.base_task.UserDatabase",
        ) as user_database_mock,
        patch(
            "app.tasks.base_task.UserManager",
        ) as user_manager_mock,
    ):
        task.session_factory = MagicMock(return_value=context)

        yield {
            "user_database": user_database_mock,
            "user_manager": user_manager_mock,
        }


def test_task_success(task, session_context, task_patches):
    _, session = session_context

    task.run_with_manager = AsyncMock(return_value=123)

    result = task(user_id=123)

    assert result == 123

    task_patches["user_database"].assert_called_once_with(
        session,
        User,
        OAuthAccount,
    )

    task_patches["user_manager"].assert_called_once_with(
        task_patches["user_database"].return_value,
    )

    task.run_with_manager.assert_awaited_once_with(
        task_patches["user_manager"].return_value,
        user_id=123,
    )

    context, _ = session_context
    context.__aenter__.assert_awaited_once()
    context.__aexit__.assert_awaited_once()


def test_task_error(task, session_context, task_patches):
    task.run_with_manager = AsyncMock(
        side_effect=ValueError("Test error"),
    )

    with pytest.raises(ValueError, match="Test error"):
        task(user_id=123)

    task.run_with_manager.assert_awaited_once_with(
        task_patches["user_manager"].return_value,
        user_id=123,
    )

    context, _ = session_context
    context.__aenter__.assert_awaited_once()
    context.__aexit__.assert_awaited_once()
