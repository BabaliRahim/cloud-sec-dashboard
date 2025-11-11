from sqlmodel import Session, select
from ..db import engine
from ..models import Finding

def get_all():
    with Session(engine) as s:
        return s.exec(select(Finding)).all()

def save(service: str, description: str, severity: str):
    with Session(engine) as s:
        f = Finding(service=service, description=description, severity=severity)
        s.add(f); s.commit(); s.refresh(f)
        return f
