import os, json
from datetime import datetime, timedelta
from jose import jwt
from passlib.context import CryptContext
from fastapi import HTTPException, status, Depends
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm

# Krav: Secrets håndtering
SECRET_KEY = os.getenv("SECRET_KEY", "test_secret_for_git") 
ALGORITHM = "HS256"
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

# Hjælpefunktioner
def load_db():
    if not os.path.exists("users.json"):
        # Krav: Opret standard admin hvis DB mangler
        return {"users": []} 
    with open("users.json", "r") as f:
        return json.load(f)

def get_user(username: str):
    db = load_db()
    for user in db["users"]:
        if user["username"] == username:
            return user
    return None

# Din eksisterende hashing logik
def verify_password(plain, hashed):
    return pwd_context.verify(plain, hashed)

def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=30)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

   
def get_password_hash(password):
    return pwd_context.hash(password)