import json
import os
from auth import get_password_hash

DB_FILE = "users.json"

def load_db():
    if not os.path.exists(DB_FILE):
        # KRAV: Opret standard admin hvis user_db mangler
        admin_pw = get_password_hash("admin123")
        initial_data = {"users": [
            {"username": "admin", "hashed_password": admin_pw, "role": "admin", "is_active": True},
            {"username": "user1", "hashed_password": admin_pw, "role": "user", "is_active": True},
            {"username": "guest1", "hashed_password": admin_pw, "role": "guest", "is_active": True}
        ]}
        with open(DB_FILE, "w") as f:
            json.dump(initial_data, f, indent=4)
    
    with open(DB_FILE, "r") as f:
        return json.load(f)

def save_db(data):
    with open(DB_FILE, "w") as f:
        json.dump(data, f, indent=4)