from sqlmodel import SQLModel, create_engine

DATABASE_URL = "sqlite:///cloudsec.db"
engine = create_engine(DATABASE_URL, echo=False)

def init_db():
    from . import models  # noqa: F401
    SQLModel.metadata.create_all(engine)
