import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from sample_registry import (
    SampleRegistry, is_valid_md5, is_valid_sha1, is_valid_sha256,
)

SHA_A = "a" * 64
SHA_B = "b" * 64


@pytest.fixture()
def registry(tmp_path):
    reg = SampleRegistry(str(tmp_path / "registry.db"))
    yield reg
    reg.close()


class TestHashValidation:
    def test_valid_hashes(self):
        assert is_valid_sha256("a" * 64)
        assert is_valid_sha1("b" * 40)
        assert is_valid_md5("c" * 32)

    def test_invalid_hashes(self):
        assert not is_valid_sha256("a" * 63)
        assert not is_valid_sha256("nothex" + "a" * 58)
        assert not is_valid_sha1("a" * 39)
        assert not is_valid_md5("a" * 31)
        assert not is_valid_sha256(None)


class TestRegisterAndGet:
    def test_register_new_sample(self, registry):
        rec = registry.register(SHA_A, sha1="s" * 40, md5="m" * 32,
                                 original_filename="a.exe", file_size=1024, source="pipeline")
        assert rec.sha256 == SHA_A
        assert rec.first_seen is not None
        assert registry.count() == 1
        assert SHA_A in registry

    def test_register_rejects_invalid_sha256(self, registry):
        with pytest.raises(ValueError):
            registry.register("not-a-sha256")

    def test_register_upsert_preserves_first_seen(self, registry):
        first = registry.register(SHA_A, original_filename="a.exe")
        second = registry.register(SHA_A, original_filename="a_renamed.exe")
        assert second.first_seen == first.first_seen
        assert second.original_filename == "a_renamed.exe"
        assert registry.count() == 1

    def test_register_upsert_does_not_clear_unspecified_fields(self, registry):
        registry.register(SHA_A, family="LokiBot")
        registry.register(SHA_A, notes="re-analysed")
        rec = registry.get(SHA_A)
        assert rec.family == "LokiBot"
        assert rec.notes == "re-analysed"


class TestMetadataUpdates:
    def test_update_metadata_partial(self, registry):
        registry.register(SHA_A, original_filename="a.exe")
        registry.update_metadata(SHA_A, family="AgentTesla", platform="windows")
        rec = registry.get(SHA_A)
        assert rec.family == "AgentTesla"
        assert rec.platform == "windows"
        assert rec.original_filename == "a.exe"  # untouched

    def test_update_metadata_unknown_sample_raises(self, registry):
        with pytest.raises(KeyError):
            registry.update_metadata(SHA_B, family="X")

    def test_update_metadata_rejects_unknown_field(self, registry):
        registry.register(SHA_A)
        with pytest.raises(ValueError):
            registry.update_metadata(SHA_A, not_a_field="x")

    def test_update_metadata_does_not_require_rebuild(self, registry):
        registry.register(SHA_A, family="Old")
        before_count = registry.count()
        registry.update_metadata(SHA_A, family="New")
        assert registry.count() == before_count
        assert registry.get(SHA_A).family == "New"


class TestQueries:
    def test_iter_all_streaming(self, registry):
        for i in range(50):
            registry.register(f"{i:064d}")
        rows = list(registry.iter_all())
        assert len(rows) == 50

    def test_families_aggregation(self, registry):
        registry.register(SHA_A, family="RedLine")
        registry.register(SHA_B, family="RedLine")
        registry.register("c" * 64, family="Emotet")
        registry.register("d" * 64)  # no family
        families = registry.families()
        assert families["RedLine"] == 2
        assert families["Emotet"] == 1

    def test_export_json(self, registry, tmp_path):
        registry.register(SHA_A)
        registry.register(SHA_B)
        out = tmp_path / "export.json"
        count = registry.export_json(str(out))
        assert count == 2
        import json
        data = json.loads(out.read_text())
        assert len(data) == 2

    def test_delete(self, registry):
        registry.register(SHA_A)
        assert registry.delete(SHA_A) is True
        assert registry.get(SHA_A) is None
        assert registry.delete(SHA_A) is False


class TestPersistence:
    def test_data_survives_reconnect(self, tmp_path):
        db_path = str(tmp_path / "persist.db")
        reg1 = SampleRegistry(db_path)
        reg1.register(SHA_A, family="Emotet")
        reg1.close()

        reg2 = SampleRegistry(db_path)
        rec = reg2.get(SHA_A)
        assert rec is not None
        assert rec.family == "Emotet"
        reg2.close()
