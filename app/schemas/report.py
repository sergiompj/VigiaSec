from pydantic import BaseModel


class ReportPaths(BaseModel):
    executive_pdf: str | None = None
    technical_pdf: str | None = None
    json: str | None = None
