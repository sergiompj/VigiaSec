from pydantic import BaseModel


class AssetOut(BaseModel):
    asset_type: str
    location: str
    parent: str | None = None
    metadata: dict = {}
