from pathlib import Path
from pydantic import BaseModel, ConfigDict, Field
import pandas as pd

class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ex_plugin_id: int
    ex_plugin_name: str
    computer: str
    ip: int

class VulnEngine:
    def  __init__(self, acas_export: str | Path):
        self.acas_export = Path(acas_export)
