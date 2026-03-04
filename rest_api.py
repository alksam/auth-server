from fastapi import APIRouter, Depends, HTTPException, status
from auth import oauth2_scheme, SECRET_KEY, ALGORITHM, get_password_hash
from jose import jwt
from database_handler import load_db, save_db

router = APIRouter()

# 1. Hent nuværende bruger (Sikkerhedslag)
def get_current_user(token: str = Depends(oauth2_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Ugyldig token")
            
        db = load_db()
        for user in db["users"]:
            if user["username"] == username:
                if not user.get("is_active", True):
                    raise HTTPException(status_code=403, detail="Konto er deaktiveret")
                return user
        raise HTTPException(status_code=401, detail="Bruger ikke fundet")
    except Exception:
        raise HTTPException(status_code=401, detail="Kunne ikke validere adgang")

# 2. Registrering med tvungne roller (Krav opfyldt)
@router.post("/register")
async def register_user(username: str, password: str, role: str = "user"):
    # Sikrer de tre påkrævede roller: admin, user, guest
    if role not in ["admin", "user", "guest"]:
        role = "user"
        
    db = load_db()
    if any(u["username"] == username for u in db["users"]):
        raise HTTPException(status_code=400, detail="Brugeren findes allerede")
    
    new_user = {
        "username": username,
        "hashed_password": get_password_hash(password),
        "role": role,
        "is_active": True
    }
    db["users"].append(new_user)
    save_db(db)
    return {"msg": f"Bruger {username} oprettet som {role}"}

# 3. Se egen profil (God til test af roller)
@router.get("/users/me")
async def read_users_me(current_user: dict = Depends(get_current_user)):
    return {
        "username": current_user["username"],
        "role": current_user["role"],
        "status": "Aktiv"
    }

# 4. Deaktiver egen konto
@router.post("/users/me/deactivate")
async def deactivate_self(current_user: dict = Depends(get_current_user)):
    db = load_db()
    for user in db["users"]:
        if user["username"] == current_user["username"]:
            user["is_active"] = False
            save_db(db)
            return {"msg": "Din konto er nu deaktiveret"}

# 5. Admin: Reaktiver bruger (RBAC Tjek)
@router.post("/admin/reactivate/{username}")
async def reactivate(username: str, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Kun admin har adgang her")
    
    db = load_db()
    for user in db["users"]:
        if user["username"] == username:
            user["is_active"] = True
            save_db(db)
            return {"msg": f"Bruger {username} er nu aktiv igen"}
    raise HTTPException(status_code=404, detail="Bruger ikke fundet")

# 6. Admin: Skift eget password
@router.post("/admin/change-password")
async def change_admin_password(new_password: str, current_user: dict = Depends(get_current_user)):
    if current_user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Kun admin kan ændre admin-password")
    
    db = load_db()
    for user in db["users"]:
        if user["username"] == current_user["username"]:
            user["hashed_password"] = get_password_hash(new_password)
            save_db(db)
            return {"msg": "Password opdateret"}