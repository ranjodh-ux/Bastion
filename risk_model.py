"""Shared finding rules used by the risk list and investigation outcomes."""
import time
RANK={"Read":1,"Write":2,"Manage":3}
RISK_TITLES={"dormant":"Dormant access","excessive":"Over-broad permission","shared":"Shared credentials"}

def risk_flags(row):
    if not row.get("level"):
        return []
    flags=[]
    days=(int(time.time())-row["last_used_at"])//86400 if row.get("last_used_at") is not None else None
    if days is not None and days>=90:
        flags.append(dict(risk_type="dormant",title=RISK_TITLES["dormant"],severity="Review",
                          narrative=f"Recorded activity indicates {days} days without use while {row['level']} access remains active."))
    if row.get("expected_level") and RANK[row["level"]]>RANK[row["expected_level"]]:
        flags.append(dict(risk_type="excessive",title=RISK_TITLES["excessive"],severity="High",
                          narrative=f"Current {row['level']} access exceeds the recorded business need of {row['expected_level']}."))
    if row.get("shared_credentials")==1:
        flags.append(dict(risk_type="shared",title=RISK_TITLES["shared"],severity="High",
                          narrative="The assessment reports shared credentials, which makes individual actions harder to attribute."))
    return flags
