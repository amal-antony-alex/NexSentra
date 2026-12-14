"""Environment-backed application settings for NexSentra."""

from dataclasses import dataclass
import hmac
import os
from urllib.parse import urlsplit
from dotenv import load_dotenv

load_dotenv()


def _csv(value: str) -> list[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


@dataclass(frozen=True)
class Settings:
    environment: str
    database_url: str
    cors_origins: tuple[str, ...]
    api_keys: tuple[tuple[str, str, str], ...]
    virustotal_api_key: str
    notification_webhook_url: str

    @classmethod
    def from_environment(cls) -> "Settings":
        environment = os.getenv("NEXSENTRA_ENV", "development").strip().lower()
        if environment not in {"development", "production"}:
            raise ValueError("NEXSENTRA_ENV must be development or production")
        raw_keys = _csv(os.getenv("NEXSENTRA_API_KEYS", ""))
        parsed_keys: list[tuple[str, str, str]] = []
        for item in raw_keys:
            parts = item.split(":", 2)
            if len(parts) != 3 or parts[1] not in {"viewer", "analyst", "admin", "ciso", "operator", "automation", "owner", "contributor", "monitor", "cef_collector", "m365_collector"}:
                raise ValueError(
                    "NEXSENTRA_API_KEYS entries must use name:role:secret "
                    "with a supported role"
                )
            name, role, secret = parts
            if name.lower().startswith(("oidc-","slack-")) or name.lower() in {"scheduler","worker","automation"} or not name or len(name)>100 or not secret.isascii() or len(secret) < 24:
                raise ValueError("API key names are required and secrets must be at least 24 characters")
            if any(existing_name == name or hmac.compare_digest(existing_secret, secret) for existing_name, _, existing_secret in parsed_keys):
                raise ValueError("NEXSENTRA_API_KEYS names and secret values must be unique")
            parsed_keys.append((name, role, secret))

        if environment == "production" and not parsed_keys:
            raise ValueError("Configure NEXSENTRA_API_KEYS before starting in production")

        database_url = os.getenv("NEXSENTRA_DATABASE_URL", "sqlite:///./nexsentra.db")
        if database_url.startswith("postgresql://"):
            database_url = database_url.replace("postgresql://", "postgresql+psycopg://", 1)
        if environment == "production" and not database_url.startswith("postgresql+"):
            raise ValueError("Production requires PostgreSQL via NEXSENTRA_DATABASE_URL")
        notification_webhook_url = os.getenv("NEXSENTRA_NOTIFICATION_WEBHOOK_URL", "").strip()
        if environment == "production" and notification_webhook_url and not notification_webhook_url.startswith("https://"):
            raise ValueError("Production notification webhooks must use HTTPS")
        cors_origins = _csv(os.getenv(
            "NEXSENTRA_CORS_ORIGINS",
            "" if environment == "production" else "http://localhost:5173,http://127.0.0.1:5173",
        ))
        if environment == "production":
            if any("*" in origin or any(c.isspace() for c in origin) for origin in cors_origins):
                raise ValueError("Production CORS origins must be explicit HTTPS origins")
            for origin in cors_origins:
                parsed = urlsplit(origin)
                if (parsed.port == 0 or parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
                        or parsed.password is not None or parsed.path or parsed.query or parsed.fragment):
                    raise ValueError("Production CORS origins must be exact HTTPS origins")

        return cls(
            environment=environment,
            database_url=database_url,
            cors_origins=tuple(cors_origins),
            api_keys=tuple(parsed_keys),
            virustotal_api_key=os.getenv("VIRUSTOTAL_API_KEY", ""),
            notification_webhook_url=notification_webhook_url,
        )


settings = Settings.from_environment()
