from pydantic import BaseModel


class FindingOut(BaseModel):
    title: str
    category: str
    severity: str
    impact: str
    recommendation: str
    evidence: str
