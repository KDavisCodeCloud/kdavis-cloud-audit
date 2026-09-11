from unittest.mock import patch

from audit.config import load_config


class TestLoadConfig:
    def test_empty_env_yields_none_values(self):
        with patch.dict("os.environ", {}, clear=True):
            cfg = load_config()
        assert cfg.cloud_decoded_api_url is None
        assert cfg.cloud_decoded_api_key is None
        assert cfg.can_submit is False

    def test_blank_string_env_treated_as_unset(self):
        with patch.dict("os.environ", {"CLOUD_DECODED_API_URL": "", "CLOUD_DECODED_API_KEY": ""}, clear=True):
            cfg = load_config()
        assert cfg.cloud_decoded_api_url is None
        assert cfg.can_submit is False

    def test_both_set_enables_submit(self):
        with patch.dict(
            "os.environ",
            {"CLOUD_DECODED_API_URL": "https://api.theclouddecoded.com", "CLOUD_DECODED_API_KEY": "cd_mcp_abc"},
            clear=True,
        ):
            cfg = load_config()
        assert cfg.can_submit is True

    def test_only_one_set_disables_submit(self):
        with patch.dict(
            "os.environ",
            {"CLOUD_DECODED_API_URL": "https://api.theclouddecoded.com"},
            clear=True,
        ):
            cfg = load_config()
        assert cfg.can_submit is False
