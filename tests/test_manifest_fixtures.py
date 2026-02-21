from __future__ import annotations

from pathlib import Path

from maestroid.skills.manifest_analysis import ManifestAnalysisSkill


FIXTURE_DIR = Path(__file__).resolve().parents[1] / "testdata" / "manifest_fixtures"


def _parse_fixture(name: str, target_sdk: int) -> dict:
    fixture_path = FIXTURE_DIR / name
    xmltree = fixture_path.read_text(encoding="utf-8")
    skill = ManifestAnalysisSkill(apk_path=Path("sample.apk"))
    return skill._parse_manifest_xmltree(xmltree, target_sdk=target_sdk)


def test_manifest_fixture_deep_link_and_implicit_exported() -> None:
    payload = _parse_fixture("deep_link_advanced.xmltree", target_sdk=30)

    exported_components = payload["exported_components"]
    service = next(item for item in exported_components if item["name"] == "com.example.SyncService")
    assert service["exported"] is True

    deep_links = payload["deep_links"]
    assert deep_links
    deep_link = next(item for item in deep_links if item["component"] == "com.example.DeepLinkActivity")
    assert deep_link["scheme"] == "https"
    assert deep_link["host"] == "example.com"
    assert deep_link["path_kind"] == "pathPrefix"
    assert deep_link["path_value"] == "/api"
    assert deep_link["auto_verify"] is True
    assert deep_link["uri_pattern"] == "https://example.com/api"

    assert payload["cleartext_traffic_permitted"] is True
    assert payload["network_security_config"] == {"resource": "@xml/network_security_config"}
    assert payload["custom_permissions"] == [
        {
            "name": "com.example.permission.CUSTOM",
            "protection_level": "signature",
        }
    ]
    assert payload["queries_visibility"] == [{"type": "package", "name": "com.partner.app"}]


def test_manifest_fixture_api31_missing_exported_warning() -> None:
    payload = _parse_fixture("api31_missing_exported.xmltree", target_sdk=31)
    exported_components = payload["exported_components"]

    activity = next(item for item in exported_components if item["name"] == "com.example.MissingExportedActivity")
    assert activity["exported"] is False
    assert any("missing explicit android:exported" in warning for warning in payload["warnings"])


def test_manifest_fixture_provider_permissions_and_file_provider() -> None:
    payload = _parse_fixture("provider_permissions.xmltree", target_sdk=30)

    authorities = payload["provider_authorities"]
    assert authorities == ["com.example.fileprovider", "com.example.secure"]

    file_provider = payload["file_provider"]
    assert file_provider == {
        "name": "androidx.core.content.FileProvider",
        "authorities": "com.example.fileprovider",
    }

    details = payload["component_details"]
    secure_provider = next(item for item in details if item["class_name"] == "com.example.SecureProvider")
    assert secure_provider["permission"] == "com.example.PERMISSION"
    assert secure_provider["read_permission"] == "com.example.READ"
    assert secure_provider["write_permission"] == "com.example.WRITE"


def test_manifest_fixture_malformed_partial_is_resilient() -> None:
    payload = _parse_fixture("malformed_partial.xmltree", target_sdk=30)

    assert isinstance(payload["exported_components"], list)
    assert isinstance(payload["intent_filters"], list)
    assert isinstance(payload["deep_links"], list)
    assert payload["exported_components"]
