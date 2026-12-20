import pathlib
from functools import lru_cache
from typing import List, Literal

from pydantic import AnyHttpUrl, BaseModel, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy import URL


class DBSettings(BaseModel):
    TYPE: Literal["postgresql", "mysql"]
    HOST: str
    PORT: int | None = None
    USER: str
    PASSWORD: SecretStr
    NAME: str
    SCHEMA: str | None = None

    @field_validator("TYPE", mode="before")
    @classmethod
    def _normalize_type(cls, value):
        return value.lower() if isinstance(value, str) else value

    @model_validator(mode="after")
    def _configure(self) -> "DBSettings":
        if self.PORT is None:
            self.PORT = 5432 if self.TYPE == "postgresql" else 3306
        if self.TYPE == "mysql" and self.SCHEMA:
            raise ValueError("SCHEMA is only supported for PostgreSQL")
        return self

    def dsn(self) -> URL:
        driver = "postgresql+psycopg" if self.TYPE == "postgresql" else "mysql+pymysql"
        return URL.create(
            drivername=driver,
            username=self.USER,
            password=self.PASSWORD.get_secret_value(),
            host=self.HOST,
            port=self.PORT,
            database=self.NAME,
        )


class SMTPSettings(BaseModel):
    HOST: str
    PORT: int = 587
    USERNAME: str | None = None
    PASSWORD: SecretStr | None = None
    FROM_EMAIL: str | None = None
    STARTTLS: bool = True # set SMTP__STARTTLS=false only for local Mailpit


class BrokerSettings(BaseModel):
    CELERY_BROKER_URL: str | None = None
    CELERY_RESULT_BACKEND: str | None = None


class RedisSettings(BaseModel):
    URL: str | None = None


class RabbitMQSettings(BaseModel):
    URL: str | None = None


class JWTSettings(BaseModel):
    ALGORITHM: str = "RS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESHTOKEN_EXPIRE_DAYS: int = 30
    PRIVATE_KEY_PATH: str | None = None
    PUBLIC_KEY_PATH: str | None = None
    PRIVATE_KEY_PEM: str | None = None
    PUBLIC_KEY_PEM: str | None = None

    def load_private_key(self) -> str | None:
        if self.PRIVATE_KEY_PEM:
            return self.PRIVATE_KEY_PEM
        if self.PRIVATE_KEY_PATH:
            return pathlib.Path(self.PRIVATE_KEY_PATH).read_text()
        return None

    def load_public_key(self) -> str | None:
        if self.PUBLIC_KEY_PEM:
            return self.PUBLIC_KEY_PEM
        if self.PUBLIC_KEY_PATH:
            return pathlib.Path(self.PUBLIC_KEY_PATH).read_text()
        return None


class AppSettings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_nested_delimiter="__",
        secrets_dir=".secrets",
        extra="ignore",
    )

    APP_NAME: str = "Auth Service"
    DEBUG: bool = False
    # Secure cookies require https. Set COOKIE_SECURE=false for local http dev only.
    COOKIE_SECURE: bool = True

    DB: DBSettings
    SMTP: SMTPSettings | None = None
    BROKER: BrokerSettings | None = None
    REDIS: RedisSettings | None = None
    RABBITMQ: RabbitMQSettings | None = None
    JWT: JWTSettings

    CORS_ORIGINS: List[AnyHttpUrl] = []
    CORS_TRUSTED_ORIGINS: List[AnyHttpUrl] = []

    OTP_PEPPER: SecretStr

    LOG_LEVEL: str = "INFO"
    LOG_FORMAT: str = "%(levelname)s:%(name)s:%(message)s"


@lru_cache
def get_settings() -> AppSettings:
    return AppSettings()