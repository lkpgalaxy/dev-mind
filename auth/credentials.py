from dataclasses import dataclass

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from email_validator import EmailNotValidError, validate_email
from starlette.concurrency import run_in_threadpool

MIN_PASSWORD_LENGTH = 15
MAX_PASSWORD_LENGTH = 128
_PASSWORD_HASHER = PasswordHasher()

# Precomputed with the same Argon2id parameters as real credentials.
DUMMY_PASSWORD_HASH = (
    "$argon2id$v=19$m=65536,t=3,p=4$1xMf+TWbW4QUmcwP1KeKHA"
    "$eET2NgERhaBcLRrAM3g/H7rstPV03xJGgYYrhhtOF28"
)


@dataclass(frozen=True)
class EmailAddress:
    registered: str
    canonical: str


def normalize_email(value: str) -> EmailAddress:
    try:
        normalized = validate_email(value.strip(), check_deliverability=False).normalized
    except EmailNotValidError:
        raise ValueError("Enter a valid email address.") from None
    return EmailAddress(normalized, normalized.casefold())


def validate_password(value: str) -> str:
    if not MIN_PASSWORD_LENGTH <= len(value) <= MAX_PASSWORD_LENGTH:
        raise ValueError(
            f"Enter a password with {MIN_PASSWORD_LENGTH}–{MAX_PASSWORD_LENGTH} characters."
        )
    return value


async def hash_password(value: str) -> str:
    return await run_in_threadpool(_PASSWORD_HASHER.hash, value)


async def verify_password(value: str, encoded_hash: str) -> bool:
    try:
        return await run_in_threadpool(_PASSWORD_HASHER.verify, encoded_hash, value)
    except (VerificationError, InvalidHashError):
        return False
