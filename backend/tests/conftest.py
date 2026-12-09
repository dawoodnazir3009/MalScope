import os
import secrets


os.environ.setdefault("JWT_SECRET", secrets.token_hex(32))
os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///:memory:"
