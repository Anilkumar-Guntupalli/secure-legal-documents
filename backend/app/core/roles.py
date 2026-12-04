VALID_ROLES = frozenset(
    {
        "admin",
        "super_admin",
        "dept_admin",
        "senior_investigator",
        "investigator",
        "legal_officer",
        "forensic_officer",
        "auditor",
        "viewer",
    }
)

ADMIN_ROLES = frozenset({"admin", "super_admin", "dept_admin"})
INVESTIGATOR_ROLES = frozenset(
    {
        "admin",
        "super_admin",
        "dept_admin",
        "senior_investigator",
        "investigator",
    }
)
LEGAL_ROLES = frozenset(
    {
        "admin",
        "super_admin",
        "legal_officer",
        "senior_investigator",
    }
)
FORENSIC_ROLES = frozenset(
    {
        "admin",
        "super_admin",
        "forensic_officer",
        "senior_investigator",
        "investigator",
    }
)
AUDITOR_ROLES = frozenset(
    {
        "admin",
        "super_admin",
        "auditor",
    }
)

ROLE_LABELS = {
    "super_admin": "Super Administrator",
    "dept_admin": "Department Administrator",
    "senior_investigator": "Senior Investigating Officer",
    "investigator": "Investigating Officer",
    "legal_officer": "Legal Officer / Prosecutor",
    "forensic_officer": "Forensic Examiner / Officer",
    "auditor": "Read-only Compliance Auditor",
    "admin": "System Administrator",
    "viewer": "Authorized Viewer",
}
