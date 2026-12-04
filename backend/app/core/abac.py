"""
Zero-Trust Attribute-Based Access Control (ABAC) Engine (Module 6)
Evaluates subject, object, and environmental attributes to enforce least-privilege security.
"""

from typing import Any
from app.models.user import User

# Institutional Department Mapping
DEPARTMENT_ROLES = {
    "admin": "MINISTRY_SECURITY_GOVERNANCE",
    "super_admin": "MINISTRY_SECURITY_GOVERNANCE",
    "dept_admin": "DIRECTORATE_GENERAL_OF_POLICE",
    "senior_investigator": "STATE_CRIME_INVESTIGATION_DEPARTMENT",
    "investigator": "DISTRICT_POLICE_DIVISION",
    "legal_officer": "DIRECTORATE_OF_PUBLIC_PROSECUTION",
    "forensic_officer": "STATE_FORENSIC_SCIENCE_LABORATORY",
    "auditor": "STATUTORY_COMPLIANCE_AND_AUDIT",
    "viewer": "JUDICIAL_PUBLIC_REGISTRY",
}

# Clearance Hierarchy (higher covers lower)
CLEARANCE_LEVELS = {
    "TOP_SECRET": 4,
    "SECRET": 3,
    "CONFIDENTIAL": 2,
    "OFFICIAL": 1,
}

USER_CLEARANCES = {
    "admin": "TOP_SECRET",
    "super_admin": "TOP_SECRET",
    "dept_admin": "TOP_SECRET",
    "senior_investigator": "SECRET",
    "investigator": "CONFIDENTIAL",
    "legal_officer": "SECRET",
    "forensic_officer": "SECRET",
    "auditor": "CONFIDENTIAL",
    "viewer": "OFFICIAL",
}

# Actions requiring Step-Up Re-Authentication
STEP_UP_ACTIONS = {
    "EXPORT_COURT_PACKAGE",
    "PERMANENT_DOCUMENT_REDACTION",
    "OFFICER_REASSIGNMENT",
    "DIGITAL_PKI_SIGNING",
    "KEY_ROTATION",
}


def evaluate_abac_policy(
    user: User,
    action: str,
    resource: dict[str, Any] | None = None,
    step_up_verified: bool = False,
) -> dict[str, Any]:
    """
    Evaluates Zero-Trust Access based on:
    1. Subject Role & Department
    2. Security Clearance Level
    3. Target Resource Classification & Case Assignment
    4. Action Sensitivity & Step-Up Requirements
    """
    user_role = user.role
    dept = DEPARTMENT_ROLES.get(user_role, "DISTRICT_POLICE_DIVISION")
    user_clearance = USER_CLEARANCES.get(user_role, "OFFICIAL")
    user_clearance_rank = CLEARANCE_LEVELS.get(user_clearance, 1)

    resource = resource or {}
    resource_classification = resource.get("classification", "OFFICIAL")
    required_clearance_rank = CLEARANCE_LEVELS.get(resource_classification, 1)

    # 1. Step-Up requirement check
    requires_step_up = action in STEP_UP_ACTIONS
    if requires_step_up and not step_up_verified:
        return {
            "allowed": False,
            "status": "STEP_UP_REQUIRED",
            "reason": f"Action '{action}' is classified as High-Sensitivity and requires cryptographic step-up re-authentication.",
            "requires_step_up": True,
            "subject": {"username": user.username, "role": user_role, "department": dept, "clearance": user_clearance},
        }

    # 2. Clearance evaluation
    if user_clearance_rank < required_clearance_rank:
        return {
            "allowed": False,
            "status": "CLEARANCE_DENIED",
            "reason": f"Security clearance level '{user_clearance}' is insufficient for target artifact classification '{resource_classification}'.",
            "requires_step_up": False,
            "subject": {"username": user.username, "role": user_role, "department": dept, "clearance": user_clearance},
        }

    # 3. Case-assignment restriction (for general investigators on restricted cases)
    if user_role == "investigator" and resource.get("assigned_officer_id"):
        assigned_id = resource.get("assigned_officer_id")
        if assigned_id != user.id and resource.get("is_confidential"):
            return {
                "allowed": False,
                "status": "CASE_ASSIGNMENT_DENIED",
                "reason": f"Investigator '{user.username}' is not the assigned officer for confidential docket #{resource.get('case_number')}.",
                "requires_step_up": False,
                "subject": {"username": user.username, "role": user_role, "department": dept, "clearance": user_clearance},
            }

    # 4. Action-specific role check
    if action == "USER_PROVISIONING" and user_role not in ["super_admin", "dept_admin", "admin"]:
        return {
            "allowed": False,
            "status": "ROLE_RESTRICTION",
            "reason": "Administrative privilege required for account management.",
            "requires_step_up": False,
            "subject": {"username": user.username, "role": user_role, "department": dept, "clearance": user_clearance},
        }

    return {
        "allowed": True,
        "status": "AUTHORIZED",
        "reason": f"Zero-trust attribute evaluation passed for action '{action}'.",
        "requires_step_up": False,
        "subject": {
            "username": user.username,
            "role": user_role,
            "department": dept,
            "clearance": user_clearance,
        },
        "resource": {
            "classification": resource_classification,
            "action": action,
        },
    }
