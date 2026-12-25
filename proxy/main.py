from fastapi import FastAPI
from proxy.config import settings
from proxy.router import router

app = FastAPI(title=settings.app_name, version="1.0.0")
app.include_router(router)


@app.get("/health")
async def health():
    return {"status": "ok", "service": settings.app_name}
