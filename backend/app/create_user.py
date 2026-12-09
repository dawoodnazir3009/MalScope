import argparse
import asyncio
from getpass import getpass

from sqlalchemy.exc import IntegrityError

from .core import Session
from .models import User
from .security import passwords


async def create_user(username, role, password):
    async with Session() as session:
        session.add(User(username=username, role=role, password_hash=passwords.hash(password)))
        try:
            await session.commit()
        except IntegrityError:
            raise SystemExit("Username already exists.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("username")
    parser.add_argument("--role", choices=["admin", "analyst"], default="analyst")
    args = parser.parse_args()
    password = getpass("Password: ")
    if not 1 <= len(args.username) <= 80 or not 12 <= len(password) <= 256:
        parser.error("Use a username of 1–80 characters and a password of 12–256 characters.")
    asyncio.run(create_user(args.username, args.role, password))
