from pydantic import BaseModel, HttpUrl


class ScanCreate(BaseModel):
    target_url: HttpUrl
