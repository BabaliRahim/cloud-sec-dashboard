from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordRequestForm
from sqlmodel import Session, select
from contextlib import asynccontextmanager

from . import db
from .deps import get_current_user, authenticate_user, create_access_token, hash_password
from .services import findings, alerts
from .models import User
# Initialize the database and create a demo user if not exists


@asynccontextmanager
async def lifespan(app):
    db.init_db()
    # demo user: demo / demo123
    with Session(db.engine) as s:
        exists = s.exec(select(User).where(User.username == "demo")).first()
        if not exists:
            u = User(username="demo", email="demo@example.com",
                     hashed_password=hash_password("demo123"))
            s.add(u)
            s.commit()
    yield
# Create FastAPI app with CORS middleware and lifespan event handler
app = FastAPI(title="Cloud Security Dashboard API", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8501", "http://127.0.0.1:8501"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.post("/auth/login")
def login(form_data: OAuth2PasswordRequestForm = Depends()):
    user = authenticate_user(form_data.username, form_data.password)
    if not user:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Incorrect username or password")
    token = create_access_token({"sub": user.username})
    return {"access_token": token, "token_type": "bearer"}


@app.get("/")
def root():
    return {"message": "CloudSec API running"}


@app.get("/findings")
def get_findings(user=Depends(get_current_user)):
    return findings.get_all()


@app.get("/alerts")
def get_alerts(user=Depends(get_current_user)):
    return alerts.get_all()
