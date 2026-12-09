"""Provisional CNSA 2.0 parameter screen; not a compliance engine.
Source reference: https://www.nsa.gov/Resources/CNSA-Suite/
Detailed policy version and applicability require human verification.
"""
def screen_cnsa_parameter(algorithm: str):
    known = {"ML-KEM-512":False,"ML-KEM-768":False,"ML-KEM-1024":True,
             "ML-DSA-44":False,"ML-DSA-65":False,"ML-DSA-87":True}
    value = known.get(algorithm)
    return {"algorithm":algorithm,
            "parameter_screen":"unknown" if value is None else ("matches_reference" if value else "differs_from_reference"),
            "policy_status":"provisional_pending_source_review",
            "applicability":"unknown","purpose":"unknown",
            "compliance":"not_assessed","human_review_required":True}
