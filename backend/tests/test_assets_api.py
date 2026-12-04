from app.core.integrity_signatures import verify_integrity_attestations
from app.models import Asset, AssetLifecycleEvent, AuditLog, Case


def create_case(db):
    case = Case(case_number="ASSET-CASE-001", title="Asset test case")
    db.add(case)
    db.commit()
    return case


def test_asset_register_and_lifecycle_are_audited_and_signed(
    client, db, users, auth_headers
):
    case = create_case(db)
    headers = auth_headers(users["investigator"])
    registered = client.post(
        "/api/assets",
        headers=headers,
        json={
            "asset_tag": "PROPERTY-001",
            "case_id": case.id,
            "name": "Mobile phone",
            "category": "Electronic device",
            "description": "Synthetic property record for testing.",
            "current_holder": "Evidence intake",
            "storage_location": "Locker A-1",
        },
    )

    assert registered.status_code == 201
    asset = registered.json()
    assert asset["status"] == "RECEIVED"
    assert asset["holder"] == "Evidence intake"

    transferred = client.post(
        f"/api/assets/{asset['id']}/lifecycle",
        headers=headers,
        json={
            "status": "TRANSFERRED",
            "holder": "Investigator A",
            "location": "Evidence room B-2",
            "notes": "Transferred for examination.",
        },
    )

    assert transferred.status_code == 200
    assert transferred.json()["status"] == "TRANSFERRED"
    assert transferred.json()["holder"] == "Investigator A"
    events = client.get(
        f"/api/assets/{asset['id']}/events",
        headers=headers,
    )
    assert events.status_code == 200
    assert [event["to_status"] for event in events.json()] == [
        "RECEIVED",
        "TRANSFERRED",
    ]
    assert events.json()[1]["from_holder"] == "Evidence intake"
    assert events.json()[1]["to_holder"] == "Investigator A"
    assert {
        row.action
        for row in db.query(AuditLog).filter_by(entity_type="police_asset")
    } == {"ASSET_REGISTERED", "ASSET_STATUS_CHANGED"}
    assert all(
        item["status"] == "VALID"
        for item in verify_integrity_attestations(db)
    )

    stored_asset = db.get(Asset, asset["id"])
    stored_asset.current_status = "DISPOSED"
    db.commit()
    listed = client.get("/api/assets", headers=headers)
    assert listed.status_code == 200
    listed_items = listed.json() if isinstance(listed.json(), list) else listed.json()["items"]
    assert listed_items[0]["status"] == "TRANSFERRED"

    stored_asset.name = "Modified without authorization"
    db.commit()
    assert client.get("/api/assets", headers=headers).status_code == 409


def test_asset_permissions_and_invalid_lifecycle_are_enforced(
    client, db, users, auth_headers
):
    case = create_case(db)
    assert client.get("/api/assets").status_code == 401
    assert client.get(
        "/api/assets",
        headers=auth_headers(users["viewer"]),
    ).status_code == 200

    viewer_headers = auth_headers(users["viewer"])
    create_payload = {
        "asset_tag": "PROPERTY-002",
        "case_id": case.id,
        "name": "Wallet",
        "category": "Personal property",
        "description": "Synthetic wallet record.",
    }
    assert client.post(
        "/api/assets",
        headers=viewer_headers,
        json=create_payload,
    ).status_code == 403

    investigator_headers = auth_headers(users["investigator"])
    created = client.post(
        "/api/assets",
        headers=investigator_headers,
        json=create_payload,
    )
    asset_id = created.json()["id"]
    assert client.get(
        f"/api/assets/{asset_id}/events",
        headers=viewer_headers,
    ).status_code == 403

    missing_holder = client.post(
        f"/api/assets/{asset_id}/lifecycle",
        headers=investigator_headers,
        json={"status": "TRANSFERRED"},
    )
    assert missing_holder.status_code == 422
    invalid_transition = client.post(
        f"/api/assets/{asset_id}/lifecycle",
        headers=investigator_headers,
        json={"status": "RETURNED"},
    )
    assert invalid_transition.status_code == 409
    assert db.get(Asset, asset_id).current_status == "RECEIVED"
    assert db.query(AssetLifecycleEvent).filter_by(asset_id=asset_id).count() == 1


def test_asset_registration_rejects_missing_case_and_duplicate_tag(
    client, db, users, auth_headers
):
    headers = auth_headers(users["admin"])
    payload = {
        "asset_tag": "PROPERTY-003",
        "case_id": 9999,
        "name": "Camera",
        "category": "Electronic device",
        "description": "Synthetic camera record.",
    }
    assert client.post(
        "/api/assets", headers=headers, json=payload
    ).status_code == 404

    case = create_case(db)
    payload["case_id"] = case.id
    assert client.post(
        "/api/assets", headers=headers, json=payload
    ).status_code == 201
    assert client.post(
        "/api/assets", headers=headers, json=payload
    ).status_code == 409
    assert db.query(Asset).count() == 1
