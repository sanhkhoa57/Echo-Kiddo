"""Shared pytest setup: the suite runs in test mode, so nothing rewrites the real network
adapters or browser registry of the machine running it (even under an admin shell)."""
import os
import pytest

os.environ["OGK_TESTING"] = "1"


@pytest.fixture
def command_sessions(tmp_path):
    """Isolated durable queue with the devices needed by a command test."""
    from sqlalchemy.orm import sessionmaker

    from server.models import Base, Child, Device, User
    from server.models.database import create_ogk_engine

    engine = create_ogk_engine(f"sqlite:///{(tmp_path / 'commands.db').as_posix()}")
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine, autoflush=False)

    def seed(*device_ids):
        with sessions.begin() as db:
            parent = User(email="queue@test.local", password_hash="unused")
            db.add(parent)
            db.flush()
            child = Child(parent_id=parent.id, display_name="Queue test")
            db.add(child)
            db.flush()
            db.add_all(Device(id=device_id, child_id=child.id, device_name=device_id, fingerprint_hash="a" * 64)
                       for device_id in device_ids)
        return sessions

    yield seed
    engine.dispose()
