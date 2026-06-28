from pydantic import BaseModel


class FindingOut(BaseModel):
    id: int
    rule_id: str
    severity: str
    title: str
    description: str
    file_name: str
    resource_name: str
    resource_type: str
    remediation: str

    model_config = {"from_attributes": True}
