from sqlalchemy import select
from sqlalchemy.orm import Session

from db.models import User

def get_user_email(db: Session, email: str) -> User | None:
    return db.scalar(select(User).where(User.email == email))

def create(db: Session, email: str, password_hash: str) -> User:
    user = User(email=email, password_hash=password_hash)
    db.add(user)
    db.flush()
    return user