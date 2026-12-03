import os
import uvicorn
from fastapi import FastAPI
from starlette.middleware.sessions import SessionMiddleware
from fastapi.staticfiles import StaticFiles

from dotenv import load_dotenv

from routers import router as api_router

load_dotenv()

app = FastAPI()

# Mount static folder (e.g., CSS, JS, images)
app.mount("/static", StaticFiles(directory="static"), name="static")


# Include your routes
app.include_router(api_router)

# Session middleware
SESSION_SECRET_KEY = os.getenv("SESSION_SECRET_KEY")
if not SESSION_SECRET_KEY:
    raise RuntimeError("SESSION_SECRET_KEY must be set")

app.add_middleware(
    SessionMiddleware,
    secret_key=SESSION_SECRET_KEY,
    same_site="lax",
    max_age=60 * 60 * 24 * 15
)

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8000))
    uvicorn.run("main:app", host="0.0.0.0", port=port)
    # uvicorn.run("main:app", host="127.0.0.1", port=port)
