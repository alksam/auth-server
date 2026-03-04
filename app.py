from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import OAuth2PasswordRequestForm
import uvicorn
from auth import verify_password, create_access_token 
from database_handler import load_db
import rest_api

app = FastAPI(title="RBAC Auth System")

# Inkluder dine ruter fra rest_api.py
app.include_router(rest_api.router)

@app.post("/token")
async def login(form_data: OAuth2PasswordRequestForm = Depends()):
    db = load_db()
    for user in db["users"]:
        if user["username"] == form_data.username:
            # Tjek password hash
            if verify_password(form_data.password, user["hashed_password"]):
                # Tjek om brugeren er aktiv (Krav: Account status)
                if not user.get("is_active", True):
                    raise HTTPException(status_code=403, detail="Konto er deaktiveret")
                
                # Opret token med rolle (Krav: Roles)
                token = create_access_token(data={"sub": user["username"], "role": user["role"]})
                return {"access_token": token, "token_type": "bearer"}
                
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Forkert brugernavn eller adgangskode",
        headers={"WWW-Authenticate": "Bearer"},
    )

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8000)