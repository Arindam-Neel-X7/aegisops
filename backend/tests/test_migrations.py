"""Unit tests for Alembic migration chain and head integrity."""

from pathlib import Path

from alembic.config import Config
from alembic.script import ScriptDirectory


def test_rca_persistence_migration_is_the_single_alembic_head() -> None:
    backend_root = Path(__file__).resolve().parents[1]
    config = Config(str(backend_root / "alembic.ini"))
    scripts = ScriptDirectory.from_config(config)

    assert scripts.get_heads() == ["20261210_0005"]
    assert len(scripts.get_heads()) == 1


def test_rca_persistence_migration_chains_from_incident_publication_dispatch() -> None:
    backend_root = Path(__file__).resolve().parents[1]
    config = Config(str(backend_root / "alembic.ini"))
    scripts = ScriptDirectory.from_config(config)

    revision = scripts.get_revision("20261207_0004")
    assert revision is not None
    assert revision.down_revision == "20261127_0003"
    assert revision.dependencies is None or len(revision.dependencies) == 0
    assert callable(revision.module.upgrade)
    assert callable(revision.module.downgrade)


def test_runtime_checkpoint_migration_is_additive_and_exports_model() -> None:
    from app.models import RCARuntimeCheckpointRecord

    backend_root = Path(__file__).resolve().parents[1]
    scripts = ScriptDirectory.from_config(Config(str(backend_root / "alembic.ini")))
    revision = scripts.get_revision("20261210_0005")
    assert revision is not None and revision.down_revision == "20261207_0004"
    assert callable(revision.module.upgrade) and callable(revision.module.downgrade)
    assert len(RCARuntimeCheckpointRecord.__table__.columns) == 10
    assert len(RCARuntimeCheckpointRecord.__table__.foreign_key_constraints) == 2


def test_incident_publication_dispatch_migration_chains_from_incident_persistence() -> (
    None
):
    backend_root = Path(__file__).resolve().parents[1]
    config = Config(str(backend_root / "alembic.ini"))
    scripts = ScriptDirectory.from_config(config)

    revision = scripts.get_revision("20261127_0003")
    assert revision is not None
    assert revision.down_revision == "20261103_0002"
    assert revision.dependencies is None or len(revision.dependencies) == 0
    assert callable(revision.module.upgrade)
    assert callable(revision.module.downgrade)


def test_incident_persistence_migration_has_foundation_down_revision() -> None:
    backend_root = Path(__file__).resolve().parents[1]
    config = Config(str(backend_root / "alembic.ini"))
    scripts = ScriptDirectory.from_config(config)

    revision = scripts.get_revision("20261103_0002")
    assert revision is not None
    assert revision.down_revision == "20260918_0001"
    assert revision.dependencies is None or len(revision.dependencies) == 0


def test_incident_persistence_migration_exports_upgrade_and_downgrade() -> None:
    backend_root = Path(__file__).resolve().parents[1]
    config = Config(str(backend_root / "alembic.ini"))
    scripts = ScriptDirectory.from_config(config)

    revision = scripts.get_revision("20261103_0002")
    assert revision is not None
    assert callable(revision.module.upgrade)
    assert callable(revision.module.downgrade)
