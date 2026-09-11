"""Config loaded from environment (.env), never hardcoded."""

import os
from dataclasses import dataclass
from typing import Optional

from dotenv import load_dotenv

load_dotenv()


@dataclass(frozen=True)
class Config:
    cloud_decoded_api_url: Optional[str]
    cloud_decoded_api_key: Optional[str]

    @property
    def can_submit(self) -> bool:
        return bool(self.cloud_decoded_api_url and self.cloud_decoded_api_key)


def load_config() -> Config:
    return Config(
        cloud_decoded_api_url=os.environ.get("CLOUD_DECODED_API_URL") or None,
        cloud_decoded_api_key=os.environ.get("CLOUD_DECODED_API_KEY") or None,
    )
