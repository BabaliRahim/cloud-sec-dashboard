from sqlmodel import Session, select
from ..db import engine
from ..models import Alert


def get_all():
    with Session(engine) as s:
        return s.exec(select(Alert)).all()


def create(message: str):
    with Session(engine) as s:
        a = Alert(message=message)
        s.add(a)
        s.commit()
        s.refresh(a)
        return a
