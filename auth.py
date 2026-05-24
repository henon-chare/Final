# auth.py

import os
from dotenv import load_dotenv  # Import this

# Load environment variables from .env file
load_dotenv()

from fastapi import HTTPException, Depends
from fastapi.security import OAuth2PasswordBearer
from pydantic import EmailStr
from sqlalchemy.orm import Session
from passlib.context import CryptContext
from datetime import datetime, timedelta
import re
import uuid
import asyncio
import smtplib
import socket
import ssl
from pathlib import Path
from email.mime.text import MIMEText
from email.utils import formatdate, make_msgid
from jose import JWTError, jwt
from typing import Optional

# Import get_db and the User model from your local files
from database import get_db
from models import User

# ---------------- Password & Lock Settings ----------------

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
MAX_ATTEMPTS = 5
LOCK_DURATION = timedelta(minutes=30)

# ---------------- JWT Settings ----------------
# CHANGED: Reading SECRET_KEY from environment variable
SECRET_KEY = os.getenv("SECRET_KEY") 
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 300

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

def hash_password(password: str):
    return pwd_context.hash(password)

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def validate_password(password: str, username: str):
    if len(password) < 8: return False, "Password too short"
    if username.lower() in password.lower(): return False, "Password too similar to username"
    if not re.search(r"[A-Z]", password): return False, "Password must contain uppercase"
    if not re.search(r"[a-z]", password): return False, "Password must contain lowercase"
    if not re.search(r"\d", password): return False, "Password must contain a number"
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password): return False, "Password must contain a special character"
    return True, ""

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def _env_value(name: str, default: str = "") -> str:
    return (os.getenv(name) or default).strip()

def _env_bool(name: str, default: bool = False) -> bool:
    value = _env_value(name, str(default)).lower()
    return value in {"1", "true", "yes", "on"}

def _mail_password() -> str:
    password = _env_value("MAIL_PASSWORD")
    server = _env_value("MAIL_SERVER").lower()
    if server == "smtp.gmail.com":
        return password.replace(" ", "")
    return password

def _frontend_base_url() -> str:
    return _env_value("FRONTEND_BASE_URL", "http://localhost:3000").rstrip("/")

def _reset_email_content(token: str) -> tuple[str, str]:
    reset_link = f"{_frontend_base_url()}/reset-password/{token}"
    body = (
        "<h1>Password Reset</h1>"
        "<p>Click the link below to reset your CyberGuard password:</p>"
        f"<p><a href='{reset_link}'>{reset_link}</a></p>"
    )
    return reset_link, body

# ---------------- EMAIL SETUP ----------------
def _smtp_connect(server: str, port: int, use_ssl: bool, timeout: int = 30):
    if not _env_bool("MAIL_FORCE_IPV4", False):
        smtp_class = smtplib.SMTP_SSL if use_ssl else smtplib.SMTP
        try:
            return smtp_class(server, port, timeout=timeout)
        except OSError as exc:
            if getattr(exc, "errno", None) != 101:
                raise

    addresses = socket.getaddrinfo(server, port, socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP)
    if not addresses:
        raise OSError(f"No IPv4 address found for {server}")

    last_error = None
    for _, _, _, _, address in addresses:
        try:
            raw_sock = socket.create_connection(address, timeout=timeout)
            if use_ssl:
                context = ssl.create_default_context()
                raw_sock = context.wrap_socket(raw_sock, server_hostname=server)
                smtp = smtplib.SMTP_SSL(timeout=timeout)
            else:
                smtp = smtplib.SMTP(timeout=timeout)
            smtp._host = server
            smtp.sock = raw_sock
            smtp.file = None
            code, msg = smtp.getreply()
            if code != 220:
                smtp.close()
                raise smtplib.SMTPConnectError(code, msg)
            return smtp
        except OSError as exc:
            last_error = exc

    raise last_error or OSError(f"Could not connect to {server}:{port}")

def send_email_sync(recipient: str, subject: str, html_body: str) -> None:
    username = _env_value("MAIL_USERNAME")
    password = _mail_password()
    sender = _env_value("MAIL_FROM") or username
    server = _env_value("MAIL_SERVER")
    port = int(_env_value("MAIL_PORT", "587"))
    use_starttls = _env_bool("MAIL_STARTTLS", True)
    use_ssl = _env_bool("MAIL_SSL_TLS", False)

    missing = [
        name for name, value in {
            "MAIL_USERNAME": username,
            "MAIL_PASSWORD": password,
            "MAIL_FROM": sender,
            "MAIL_SERVER": server,
        }.items()
        if not value
    ]
    if missing:
        raise RuntimeError(f"Missing mail settings: {', '.join(missing)}")

    message = MIMEText(html_body, "html", "utf-8")
    message["Subject"] = subject
    message["From"] = sender
    message["To"] = recipient
    message["Date"] = formatdate(localtime=True)
    message["Message-ID"] = make_msgid(domain=(sender.split("@", 1)[-1] if "@" in sender else None))

    with _smtp_connect(server, port, use_ssl, timeout=30) as smtp:
        smtp.ehlo()
        if use_starttls and not use_ssl:
            smtp.starttls()
            smtp.ehlo()
        smtp.login(username, password)
        smtp.sendmail(sender, [recipient], message.as_string())

async def send_reset_email(email, token):
    _, body = _reset_email_content(token)
    await asyncio.to_thread(send_email_sync, email, "Password Reset", body)

def save_reset_email_locally(email: str, token: str) -> str:
    reset_link, body = _reset_email_content(token)
    mailbox_dir = Path(__file__).resolve().parent / "mailbox"
    mailbox_dir.mkdir(exist_ok=True)
    safe_email = re.sub(r"[^A-Za-z0-9_.-]", "_", email)
    output_path = mailbox_dir / f"reset_{safe_email}.html"
    output_path.write_text(body, encoding="utf-8")
    return reset_link

# ---------------- Auth Functions ----------------

def register_user(db: Session, User, username: str, email: EmailStr, password: str):
    valid, msg = validate_password(password, username)
    if not valid: raise HTTPException(status_code=400, detail=msg)
    
    existing = db.query(User).filter((User.username==username)|(User.email==email)).first()
    if existing: raise HTTPException(status_code=400, detail="Username or email already exists")
    
    new_user = User(username=username, email=email, password_hash=hash_password(password))
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return {"message": "User registered successfully"}

def login_user(db: Session, User, LoginAttempt, username: str, password: str):
    user = db.query(User).filter(User.username==username).first()
    if not user: raise HTTPException(status_code=400, detail="User not found")
    
    if user.is_locked and user.locked_until and user.locked_until > datetime.utcnow():
        raise HTTPException(status_code=403, detail=f"Account locked until {user.locked_until}")
    elif user.is_locked and user.locked_until and user.locked_until <= datetime.utcnow():
        user.is_locked = False
        user.locked_until = None
        db.commit()
    
    if not verify_password(password, user.password_hash):
        attempt = LoginAttempt(user_id=user.id, success=False)
        db.add(attempt)
        db.commit()

        attempts = db.query(LoginAttempt).filter(
            LoginAttempt.user_id==user.id,
            LoginAttempt.success==False,
            LoginAttempt.attempt_time > datetime.utcnow() - timedelta(minutes=30)
        ).count()

        if attempts >= MAX_ATTEMPTS:
            user.is_locked = True
            user.locked_until = datetime.utcnow() + LOCK_DURATION
            db.commit()
            raise HTTPException(status_code=403, detail="Account locked for 30 minutes")

        raise HTTPException(status_code=400, detail="Incorrect password")
    
    attempt = LoginAttempt(user_id=user.id, success=True)
    db.add(attempt)
    db.commit()
    
    # Generate Token
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(data={"sub": user.username}, expires_delta=access_token_expires)
    
    return {"access_token": access_token, "token_type": "bearer", "message": "Login successful"}

async def forgot_password(db: Session, User, email: EmailStr):
    user = db.query(User).filter(User.email==email).first()
    if not user: raise HTTPException(status_code=400, detail="Email not found")
    
    token = str(uuid.uuid4())
    user.reset_token = token
    db.commit()
    try:
        await send_reset_email(user.email, token)
        return {"message": "Password reset email sent"}
    except Exception as exc:
        reset_link = save_reset_email_locally(user.email, token)
        if _env_bool("MAIL_LOCAL_FALLBACK", True):
            return {
                "message": f"SMTP is unavailable, so use this reset link: {reset_link}",
                "reset_link": reset_link,
            }
        raise HTTPException(status_code=502, detail=f"Password reset email could not be delivered by SMTP: {exc}")

def reset_password(db: Session, User, token: str, email: str, new_password: str):
    user = db.query(User).filter(User.reset_token==token).first()
    if not user: raise HTTPException(status_code=400, detail="Invalid token")
    if user.email.lower() != email.lower():
        raise HTTPException(status_code=400, detail="Email does not match the reset request")
    
    valid, msg = validate_password(new_password, user.username)
    if not valid: raise HTTPException(status_code=400, detail=msg)
    
    user.password_hash = hash_password(new_password)
    user.reset_token = None
    db.commit()
    return {"message": "Password reset successful"}

# ---------------- FIXED get_current_user ----------------
def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise HTTPException(status_code=401, detail="Invalid authentication credentials")
    except JWTError:
        raise HTTPException(status_code=401, detail="Could not validate credentials")
    
    user = db.query(User).filter(User.username == username).first()
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return user