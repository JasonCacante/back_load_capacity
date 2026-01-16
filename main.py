import datetime
import random
from typing import List

from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
from jose import JWTError, jwt
from passlib.context import CryptContext
from pydantic import BaseModel

# --- Authentication Configuration ---
SECRET_KEY = "a_very_secret_key_that_should_be_in_an_env_file"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# Password hashing context
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# OAuth2 scheme
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token")

# --- Database (Fake) ---
# In a real application, this would be a database query.
# Hashed password for "admin"
fake_users_db = {
    "admin": {
        "username": "admin",
        "full_name": "Admin User",
        "hashed_password": pwd_context.hash("admin"),
        "disabled": False,
    }
}


# --- Pydantic Models ---
class User(BaseModel):
    username: str
    full_name: str | None = None
    disabled: bool | None = None


class Token(BaseModel):
    access_token: str
    token_type: str


class TokenData(BaseModel):
    username: str | None = None


class DeviceData(BaseModel):
    device_id: str
    timestamp: datetime.datetime
    person_count: int
    alert_level: str  # 'green', 'yellow', 'red'


# --- Authentication Functions ---
def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)


def get_user(db, username: str):
    if username in db:
        user_dict = db[username]
        return User(**user_dict)


def create_access_token(data: dict, expires_delta: datetime.timedelta | None = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.datetime.now(datetime.timezone.utc) + expires_delta
    else:
        expire = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(
            minutes=15
        )
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


async def get_current_active_user(token: str = Depends(oauth2_scheme)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
        token_data = TokenData(username=username)
    except JWTError:
        raise credentials_exception
    user = get_user(fake_users_db, username=token_data.username)
    if user is None or user.disabled:
        raise credentials_exception
    return user


# --- FastAPI App Initialization ---
app = FastAPI()

origins = [
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "https://d620bdb4962a.ngrok-free.app",
    "https://desktop-wsl.tailbcb0b9.ts.net",
    "http://177.253.218.138:5173",
    "https://177.253.218.138:5173",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization"],
)


# --- API Endpoints ---
@app.post("/token", response_model=Token)
async def login_for_access_token(form_data: OAuth2PasswordRequestForm = Depends()):
    user = get_user(fake_users_db, form_data.username)
    if not user or not verify_password(
        form_data.password, fake_users_db[user.username]["hashed_password"]
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    access_token_expires = datetime.timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user.username}, expires_delta=access_token_expires
    )
    return {"access_token": access_token, "token_type": "bearer"}


@app.get("/")
def read_root():
    return {"message": "CCT Backend is running"}


# --- Simulated Data Section ---
simulated_data_history = []


@app.on_event("startup")
def startup_event():
    """Generate some initial historical data when the server starts."""
    now = datetime.datetime.now()
    for i in range(20):
        timestamp = now - datetime.timedelta(minutes=i)
        person_count = random.randint(5, 100)
        level = "green"
        if 50 < person_count <= 85:
            level = "yellow"
        elif person_count > 85:
            level = "red"

        simulated_data_history.insert(
            0,
            DeviceData(
                device_id="device_01",
                timestamp=timestamp,
                person_count=person_count,
                alert_level=level,
            ),
        )


# --- Protected Endpoint ---
@app.get("/api/v1/device-data", response_model=List[DeviceData])
def get_device_data(current_user: User = Depends(get_current_active_user)):
    """
    This endpoint simulates a real-time data feed and is protected.
    A new data point is generated and added to the history with each call.
    """
    person_count = random.randint(5, 100)
    level = "green"
    if 50 < person_count <= 85:
        level = "yellow"
    elif person_count > 85:
        level = "red"

    new_data_point = DeviceData(
        device_id="device_01",
        timestamp=datetime.datetime.now(),
        person_count=person_count,
        alert_level=level,
    )

    simulated_data_history.append(new_data_point)
    if len(simulated_data_history) > 50:
        simulated_data_history.pop(0)

    return simulated_data_history
