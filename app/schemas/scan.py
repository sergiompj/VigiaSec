from pydantic import BaseModel, HttpUrl


class ScanCreateRequest(BaseModel):
    target_url: HttpUrl
    mode: str = "passive"
    authenticated: bool = False
    auth: dict | None = None
    max_pages: int = 25
    max_depth: int = 3
    notes: str | None = None
