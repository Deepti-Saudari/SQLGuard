"""Minimal SCIM 2.0 Users and Groups service for organization provisioning."""
from __future__ import annotations

import json
import os
import re
import secrets
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse, Response


SCIM_BASE = "urn:ietf:params:scim:api:messages:2.0:"
USER_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:User"
GROUP_SCHEMA = "urn:ietf:params:scim:schemas:core:2.0:Group"
router = APIRouter(prefix="/scim/v2", tags=["SCIM 2.0"])


class SCIMError(Exception):
    def __init__(self, status: int, body: dict[str, Any]):
        self.status = status
        self.body = body


def _error(status: int, detail: str, scim_type: str | None = None):
    body = {"schemas": [SCIM_BASE + "Error"], "status": str(status), "detail": detail}
    if scim_type:
        body["scimType"] = scim_type
    raise SCIMError(status, body)


def _raise_duplicate_if_integrity_error(exc: Exception, detail: str) -> None:
    if exc.__class__.__name__ == "IntegrityError":
        _error(409, detail, "uniqueness")
    raise exc


def _authorize(authorization: str | None = Header(default=None)) -> None:
    from .security import extract_bearer_token

    expected = os.getenv("SQLGUARD_SCIM_TOKEN", "")
    if not expected:
        _error(503, "SCIM provisioning is not configured")
    supplied = extract_bearer_token(authorization)
    if not secrets.compare_digest(supplied, expected):
        _error(401, "A valid SCIM bearer token is required")


@lru_cache(maxsize=8)
def _engine(url: str):
    from sqlalchemy import create_engine
    from sqlalchemy.engine import make_url

    parsed = make_url(url)
    if parsed.get_backend_name() != "postgresql":
        raise ValueError("SCIM control storage must use PostgreSQL")
    if parsed.drivername in {"postgres", "postgresql"}:
        parsed = parsed.set(drivername="postgresql+psycopg")
    return create_engine(parsed, pool_pre_ping=True, pool_size=3, max_overflow=3, pool_recycle=1800,
                         pool_timeout=5, connect_args={"connect_timeout": 5})


def _url() -> str:
    url = os.getenv("SQLGUARD_SCIM_DATABASE_URL")
    if not url:
        _error(503, "SCIM database storage is not configured")
    return url


@contextmanager
def _connection(write: bool = False, url: str | None = None):
    from sqlalchemy import text

    engine = _engine(url or _url())
    if write:
        with engine.begin() as conn:
            yield conn, text
    else:
        with engine.connect() as conn:
            conn.exec_driver_sql("SET TRANSACTION READ ONLY")
            yield conn, text


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _user_resource(row: Any, groups: list[dict[str, str]] | None = None, base_url: str = "") -> dict[str, Any]:
    item = dict(row._mapping if hasattr(row, "_mapping") else row)
    attrs = dict(item.get("attributes") or {})
    created = item["created_at"].isoformat() if item.get("created_at") else _now()
    modified = item["modified_at"].isoformat() if item.get("modified_at") else created
    resource = {
        **attrs,
        "schemas": [USER_SCHEMA],
        "id": item["id"],
        "userName": item["user_name"],
        "displayName": item.get("display_name") or item["user_name"],
        "active": bool(item["active"]),
        "meta": {"resourceType": "User", "created": created, "lastModified": modified, "location": f"{base_url}/Users/{item['id']}"},
    }
    if item.get("external_id"):
        resource["externalId"] = item["external_id"]
    if groups:
        resource["groups"] = groups
    return resource


def _group_resource(row: Any, members: list[dict[str, str]], base_url: str = "") -> dict[str, Any]:
    item = dict(row._mapping if hasattr(row, "_mapping") else row)
    attrs = dict(item.get("attributes") or {})
    created = item["created_at"].isoformat() if item.get("created_at") else _now()
    modified = item["modified_at"].isoformat() if item.get("modified_at") else created
    resource = {
        **attrs,
        "schemas": [GROUP_SCHEMA],
        "id": item["id"],
        "displayName": item["display_name"],
        "members": members,
        "meta": {"resourceType": "Group", "created": created, "lastModified": modified, "location": f"{base_url}/Groups/{item['id']}"},
    }
    if item.get("external_id"):
        resource["externalId"] = item["external_id"]
    return resource


def _user_groups(conn, text, user_id: str) -> list[dict[str, str]]:
    rows = conn.execute(text("""
        SELECT g.id, g.display_name FROM sqlguard_scim.groups g
        JOIN sqlguard_scim.group_members m ON m.group_id = g.id WHERE m.user_id = :user_id
        ORDER BY lower(g.display_name)
    """), {"user_id": user_id}).fetchall()
    return [{"value": row.id, "display": row.display_name, "$ref": f"/scim/v2/Groups/{row.id}"} for row in rows]


def find_provisioned_user(username: str, url: str | None = None) -> dict[str, Any] | None:
    """Read an active SCIM profile for the Streamlit sign-in gate."""
    database_url = url or os.getenv("SQLGUARD_SCIM_READ_DATABASE_URL") or os.getenv("SQLGUARD_SCIM_DATABASE_URL")
    if not database_url:
        raise ValueError("SCIM directory read connection is not configured")
    from sqlalchemy import text

    with _connection(url=database_url) as (conn, text):
        row = conn.execute(text("SELECT * FROM sqlguard_scim.users WHERE lower(user_name) = lower(:username)"), {"username": username}).first()
        if not row:
            return None
        return _user_resource(row, groups=_user_groups(conn, text, row.id))


def _parse_filter(value: str | None, allowed: set[str]) -> tuple[str, str] | None:
    if not value:
        return None
    match = re.fullmatch(r'\s*([A-Za-z][A-Za-z0-9.]*)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*', value, flags=re.I)
    if not match or match.group(1).lower() not in allowed:
        _error(400, "Only simple eq filters on supported attributes are accepted", "invalidFilter")
    return match.group(1).lower(), match.group(2).replace('\\"', '"')


def _list_response(resources: list[dict[str, Any]], total: int, start: int, count: int) -> dict[str, Any]:
    return {"schemas": [SCIM_BASE + "ListResponse"], "totalResults": total, "startIndex": start,
            "itemsPerPage": len(resources), "Resources": resources}


def _ensure_user_exists(conn, text, user_id: str) -> None:
    if not conn.execute(text("SELECT 1 FROM sqlguard_scim.users WHERE id=:id"), {"id": user_id}).first():
        _error(400, f"Group member user id {user_id} does not exist")


def _members(conn, text, group_id: str) -> list[dict[str, str]]:
    rows = conn.execute(text("""
        SELECT u.id, u.user_name FROM sqlguard_scim.users u
        JOIN sqlguard_scim.group_members m ON m.user_id=u.id WHERE m.group_id=:group_id
        ORDER BY lower(u.user_name)
    """), {"group_id": group_id}).fetchall()
    return [{"value": row.id, "display": row.user_name, "type": "User", "$ref": f"/scim/v2/Users/{row.id}"} for row in rows]


def _resource_attrs(payload: dict[str, Any], excluded: set[str]) -> str:
    attrs = {key: value for key, value in payload.items() if key not in excluded and key not in {"schemas", "meta", "id"}}
    return json.dumps(attrs, separators=(",", ":"))


def _user_fields(payload: dict[str, Any]) -> tuple[str, str, bool, str | None]:
    username = str(payload.get("userName") or "").strip().lower()
    if not username or "@" not in username:
        _error(400, "userName must be a valid email address", "invalidValue")
    display = str(payload.get("displayName") or username).strip()[:255]
    active = payload.get("active", True)
    if not isinstance(active, bool):
        _error(400, "active must be a boolean", "invalidValue")
    external_id = payload.get("externalId")
    return username, display, active, str(external_id)[:255] if external_id is not None else None


def _upsert_member_ids(conn, text, group_id: str, member_items: Any, *, replace=False) -> None:
    if not isinstance(member_items, list):
        _error(400, "members must be an array", "invalidValue")
    if replace:
        conn.execute(text("DELETE FROM sqlguard_scim.group_members WHERE group_id=:group_id"), {"group_id": group_id})
    for member in member_items:
        if not isinstance(member, dict) or not member.get("value"):
            _error(400, "Each group member must include a user id in value", "invalidValue")
        user_id = str(member["value"])
        _ensure_user_exists(conn, text, user_id)
        conn.execute(text("""
            INSERT INTO sqlguard_scim.group_members (group_id,user_id) VALUES (:group_id,:user_id)
            ON CONFLICT (group_id,user_id) DO NOTHING
        """), {"group_id": group_id, "user_id": user_id})


def _get_user(conn, text, user_id: str, base: str):
    row = conn.execute(text("SELECT * FROM sqlguard_scim.users WHERE id=:id"), {"id": user_id}).first()
    if not row:
        _error(404, "User not found")
    return _user_resource(row, groups=_user_groups(conn, text, user_id), base_url=base)


def _get_group(conn, text, group_id: str, base: str):
    row = conn.execute(text("SELECT * FROM sqlguard_scim.groups WHERE id=:id"), {"id": group_id}).first()
    if not row:
        _error(404, "Group not found")
    return _group_resource(row, _members(conn, text, group_id), base_url=base)


def _paged(start_index: int, count: int) -> tuple[int, int]:
    if start_index < 1 or count < 0:
        _error(400, "startIndex must be at least 1 and count cannot be negative", "invalidValue")
    return start_index, min(count, 200)


@router.get("/ServiceProviderConfig")
def service_provider_config(authorization: str | None = Header(default=None)):
    _authorize(authorization)
    return {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"],
            "patch": {"supported": True}, "bulk": {"supported": False, "maxOperations": 0, "maxPayloadSize": 0},
            "filter": {"supported": True, "maxResults": 200}, "changePassword": {"supported": False},
            "sort": {"supported": False}, "etag": {"supported": False},
            "authenticationSchemes": [{"type": "oauthbearertoken", "name": "Bearer", "description": "Provisioning bearer token", "specUri": "https://www.rfc-editor.org/rfc/rfc7644.html", "primary": True}]}


@router.get("/ResourceTypes")
def resource_types(authorization: str | None = Header(default=None)):
    _authorize(authorization)
    return _list_response([
        {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": "User", "name": "User", "endpoint": "/Users", "schema": USER_SCHEMA, "meta": {"resourceType": "ResourceType"}},
        {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"], "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": GROUP_SCHEMA, "meta": {"resourceType": "ResourceType"}},
    ], 2, 1, 2)


@router.get("/Schemas")
def schemas(authorization: str | None = Header(default=None)):
    _authorize(authorization)
    return _list_response([
        {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"], "id": USER_SCHEMA, "name": "User", "description": "Core User", "attributes": []},
        {"schemas": ["urn:ietf:params:scim:schemas:core:2.0:Schema"], "id": GROUP_SCHEMA, "name": "Group", "description": "Core Group", "attributes": []},
    ], 2, 1, 2)


@router.get("/Users")
def list_users(filter: str | None = None, startIndex: int = 1, count: int = 100, authorization: str | None = Header(default=None)):
    _authorize(authorization)
    start, size = _paged(startIndex, count)
    parsed = _parse_filter(filter, {"username", "displayname", "externalid", "active"})
    where, params = "", {}
    if parsed:
        field, value = parsed
        column = {"username": "user_name", "displayname": "display_name", "externalid": "external_id", "active": "active"}[field]
        where = f" WHERE lower(CAST({column} AS TEXT)) = lower(:filter)"
        params["filter"] = value
    base = os.getenv("SQLGUARD_SCIM_BASE_URL", "").rstrip("/") + "/scim/v2"
    with _connection() as (conn, text):
        total = conn.execute(text("SELECT count(*) FROM sqlguard_scim.users" + where), params).scalar_one()
        rows = conn.execute(text("SELECT * FROM sqlguard_scim.users" + where + " ORDER BY lower(user_name) OFFSET :offset LIMIT :limit"), {**params, "offset": start - 1, "limit": size}).fetchall()
        resources = [_user_resource(row, groups=_user_groups(conn, text, row.id), base_url=base) for row in rows]
    return _list_response(resources, total, start, size)


@router.get("/Users/{user_id}")
def get_user(user_id: str, authorization: str | None = Header(default=None)):
    _authorize(authorization)
    base = os.getenv("SQLGUARD_SCIM_BASE_URL", "").rstrip("/") + "/scim/v2"
    with _connection() as (conn, text):
        return _get_user(conn, text, user_id, base)


@router.post("/Users", status_code=201)
async def create_user(request: Request, authorization: str | None = Header(default=None)):
    _authorize(authorization)
    payload = await request.json()
    if not isinstance(payload, dict):
        _error(400, "User payload must be a JSON object", "invalidSyntax")
    username, display, active, external_id = _user_fields(payload)
    user_id = str(uuid.uuid4())
    attrs = _resource_attrs(payload, {"userName", "displayName", "active", "externalId"})
    try:
        with _connection(write=True) as (conn, text):
            conn.execute(text("INSERT INTO sqlguard_scim.users (id,user_name,external_id,display_name,active,attributes) VALUES (:id,:username,:external,:display,:active,CAST(:attrs AS JSONB))"),
                         {"id": user_id, "username": username, "external": external_id, "display": display, "active": active, "attrs": attrs})
            resource = _get_user(conn, text, user_id, os.getenv("SQLGUARD_SCIM_BASE_URL", "").rstrip("/") + "/scim/v2")
    except Exception as exc:
        _raise_duplicate_if_integrity_error(exc, "A user with that userName already exists")
    return JSONResponse(status_code=201, content=resource, headers={"Location": resource["meta"]["location"]})


@router.put("/Users/{user_id}")
async def replace_user(user_id: str, request: Request, authorization: str | None = Header(default=None)):
    _authorize(authorization)
    payload = await request.json()
    if not isinstance(payload, dict):
        _error(400, "User payload must be a JSON object", "invalidSyntax")
    username, display, active, external_id = _user_fields(payload)
    attrs = _resource_attrs(payload, {"userName", "displayName", "active", "externalId"})
    with _connection(write=True) as (conn, text):
        if not conn.execute(text("SELECT 1 FROM sqlguard_scim.users WHERE id=:id"), {"id": user_id}).first():
            _error(404, "User not found")
        conn.execute(text("UPDATE sqlguard_scim.users SET user_name=:username,display_name=:display,active=:active,external_id=:external,attributes=CAST(:attrs AS JSONB),modified_at=now() WHERE id=:id"),
                     {"id": user_id, "username": username, "display": display, "active": active, "external": external_id, "attrs": attrs})
        return _get_user(conn, text, user_id, os.getenv("SQLGUARD_SCIM_BASE_URL", "").rstrip("/") + "/scim/v2")


@router.patch("/Users/{user_id}")
async def patch_user(user_id: str, request: Request, authorization: str | None = Header(default=None)):
    _authorize(authorization)
    payload = await request.json()
    operations = payload.get("Operations", []) if isinstance(payload, dict) else []
    if not isinstance(operations, list):
        _error(400, "Operations must be an array", "invalidSyntax")
    with _connection(write=True) as (conn, text):
        row = conn.execute(text("SELECT * FROM sqlguard_scim.users WHERE id=:id FOR UPDATE"), {"id": user_id}).first()
        if not row:
            _error(404, "User not found")
        username, display, active, external_id = row.user_name, row.display_name, bool(row.active), row.external_id
        attrs = dict(row.attributes or {})
        for operation in operations:
            op = str(operation.get("op", "replace")).lower()
            path = str(operation.get("path", "")).lower()
            value = operation.get("value")
            if op not in {"add", "replace", "remove"}:
                _error(400, "Unsupported PATCH operation", "invalidSyntax")
            if path in {"active", "username", "displayname", "externalid"}:
                if op == "remove":
                    if path == "active": active = False
                    elif path == "username": _error(400, "userName cannot be removed", "mutability")
                    elif path == "displayname": display = username
                    else: external_id = None
                elif path == "active":
                    if not isinstance(value, bool): _error(400, "active must be a boolean", "invalidValue")
                    active = value
                elif path == "username": username = str(value).strip().lower()
                elif path == "displayname": display = str(value).strip()[:255]
                else: external_id = str(value)[:255] if value is not None else None
            else:
                key = path.split(".")[0] if path else ""
                if not key:
                    if not isinstance(value, dict): _error(400, "Pathless PATCH values must be objects", "invalidValue")
                    for k, v in value.items():
                        attrs[k] = v
                elif op == "remove":
                    attrs.pop(key, None)
                elif "." in path:
                    parent, child = path.split(".", 1)
                    nested = dict(attrs.get(parent) or {})
                    nested[child] = value
                    attrs[parent] = nested
                else:
                    attrs[key] = value
        if "@" not in username:
            _error(400, "userName must be a valid email address", "invalidValue")
        conn.execute(text("UPDATE sqlguard_scim.users SET user_name=:username,display_name=:display,active=:active,external_id=:external,attributes=CAST(:attrs AS JSONB),modified_at=now() WHERE id=:id"),
                     {"id": user_id, "username": username, "display": display, "active": active, "external": external_id, "attrs": json.dumps(attrs)})
        return _get_user(conn, text, user_id, os.getenv("SQLGUARD_SCIM_BASE_URL", "").rstrip("/") + "/scim/v2")


@router.delete("/Users/{user_id}", status_code=204)
def delete_user(user_id: str, authorization: str | None = Header(default=None)):
    _authorize(authorization)
    with _connection(write=True) as (conn, text):
        result = conn.execute(text("UPDATE sqlguard_scim.users SET active=FALSE,modified_at=now() WHERE id=:id"), {"id": user_id})
        if result.rowcount == 0:
            _error(404, "User not found")
        conn.execute(text("DELETE FROM sqlguard_scim.group_members WHERE user_id=:id"), {"id": user_id})
    return Response(status_code=204)


@router.get("/Groups")
def list_groups(filter: str | None = None, startIndex: int = 1, count: int = 100, authorization: str | None = Header(default=None)):
    _authorize(authorization)
    start, size = _paged(startIndex, count)
    parsed = _parse_filter(filter, {"displayname", "externalid"})
    where, params = "", {}
    if parsed:
        column = {"displayname": "display_name", "externalid": "external_id"}[parsed[0]]
        where, params["filter"] = f" WHERE lower(CAST({column} AS TEXT))=lower(:filter)", parsed[1]
    base = os.getenv("SQLGUARD_SCIM_BASE_URL", "").rstrip("/") + "/scim/v2"
    with _connection() as (conn, text):
        total = conn.execute(text("SELECT count(*) FROM sqlguard_scim.groups" + where), params).scalar_one()
        rows = conn.execute(text("SELECT * FROM sqlguard_scim.groups" + where + " ORDER BY lower(display_name) OFFSET :offset LIMIT :limit"), {**params, "offset": start - 1, "limit": size}).fetchall()
        resources = [_group_resource(row, _members(conn, text, row.id), base_url=base) for row in rows]
    return _list_response(resources, total, start, size)


@router.get("/Groups/{group_id}")
def get_group(group_id: str, authorization: str | None = Header(default=None)):
    _authorize(authorization)
    with _connection() as (conn, text):
        return _get_group(conn, text, group_id, os.getenv("SQLGUARD_SCIM_BASE_URL", "").rstrip("/") + "/scim/v2")


@router.post("/Groups", status_code=201)
async def create_group(request: Request, authorization: str | None = Header(default=None)):
    _authorize(authorization)
    payload = await request.json()
    name = str(payload.get("displayName") or "").strip() if isinstance(payload, dict) else ""
    if not name:
        _error(400, "displayName is required", "invalidValue")
    group_id = str(uuid.uuid4())
    external = payload.get("externalId")
    attrs = _resource_attrs(payload, {"displayName", "externalId", "members"})
    with _connection(write=True) as (conn, text):
        try:
            conn.execute(text("INSERT INTO sqlguard_scim.groups (id,display_name,external_id,attributes) VALUES (:id,:name,:external,CAST(:attrs AS JSONB))"),
                         {"id": group_id, "name": name, "external": str(external)[:255] if external else None, "attrs": attrs})
        except Exception as exc:
            _raise_duplicate_if_integrity_error(exc, "A group with that displayName already exists")
        _upsert_member_ids(conn, text, group_id, payload.get("members", []))
        resource = _get_group(conn, text, group_id, os.getenv("SQLGUARD_SCIM_BASE_URL", "").rstrip("/") + "/scim/v2")
    return JSONResponse(status_code=201, content=resource, headers={"Location": resource["meta"]["location"]})


@router.put("/Groups/{group_id}")
async def replace_group(group_id: str, request: Request, authorization: str | None = Header(default=None)):
    _authorize(authorization)
    payload = await request.json()
    name = str(payload.get("displayName") or "").strip() if isinstance(payload, dict) else ""
    if not name:
        _error(400, "displayName is required", "invalidValue")
    external = payload.get("externalId")
    attrs = _resource_attrs(payload, {"displayName", "externalId", "members"})
    with _connection(write=True) as (conn, text):
        if not conn.execute(text("SELECT 1 FROM sqlguard_scim.groups WHERE id=:id"), {"id": group_id}).first():
            _error(404, "Group not found")
        conn.execute(text("UPDATE sqlguard_scim.groups SET display_name=:name,external_id=:external,attributes=CAST(:attrs AS JSONB),modified_at=now() WHERE id=:id"),
                     {"id": group_id, "name": name, "external": str(external)[:255] if external else None, "attrs": attrs})
        _upsert_member_ids(conn, text, group_id, payload.get("members", []), replace=True)
        return _get_group(conn, text, group_id, os.getenv("SQLGUARD_SCIM_BASE_URL", "").rstrip("/") + "/scim/v2")


@router.patch("/Groups/{group_id}")
async def patch_group(group_id: str, request: Request, authorization: str | None = Header(default=None)):
    _authorize(authorization)
    payload = await request.json()
    operations = payload.get("Operations", []) if isinstance(payload, dict) else []
    if not isinstance(operations, list):
        _error(400, "Operations must be an array", "invalidSyntax")
    with _connection(write=True) as (conn, text):
        row = conn.execute(text("SELECT * FROM sqlguard_scim.groups WHERE id=:id FOR UPDATE"), {"id": group_id}).first()
        if not row:
            _error(404, "Group not found")
        name, external, attrs = row.display_name, row.external_id, dict(row.attributes or {})
        for operation in operations:
            op = str(operation.get("op", "replace")).lower()
            path = str(operation.get("path", "")).lower()
            value = operation.get("value")
            if op not in {"add", "replace", "remove"}:
                _error(400, "Unsupported PATCH operation", "invalidSyntax")
            member_filter = re.fullmatch(r'members(?:\[value\s+eq\s+"([^"]+)"\])?', path, flags=re.I)
            if member_filter or (not path and isinstance(value, dict) and "members" in value):
                values = value.get("members", []) if not path and isinstance(value, dict) else value
                if op == "remove":
                    filtered_id = member_filter.group(1) if member_filter else None
                    if filtered_id:
                        conn.execute(text("DELETE FROM sqlguard_scim.group_members WHERE group_id=:group_id AND user_id=:user_id"), {"group_id": group_id, "user_id": filtered_id})
                    elif not path:
                        conn.execute(text("DELETE FROM sqlguard_scim.group_members WHERE group_id=:id"), {"id": group_id})
                    elif not values:
                        conn.execute(text("DELETE FROM sqlguard_scim.group_members WHERE group_id=:id"), {"id": group_id})
                    else:
                        for member in values if isinstance(values, list) else [values]:
                            conn.execute(text("DELETE FROM sqlguard_scim.group_members WHERE group_id=:group_id AND user_id=:user_id"), {"group_id": group_id, "user_id": str(member.get("value", ""))})
                else:
                    _upsert_member_ids(conn, text, group_id, values if isinstance(values, list) else [values], replace=(op == "replace"))
            elif path in {"displayname", "externalid"}:
                if op == "remove":
                    if path == "displayname": _error(400, "displayName cannot be removed", "mutability")
                    external = None
                elif path == "displayname": name = str(value).strip()
                else: external = str(value)[:255] if value is not None else None
            elif not path and isinstance(value, dict):
                for key, item in value.items(): attrs[key] = item
            elif op == "remove":
                attrs.pop(path.split(".")[0], None)
            else:
                attrs[path.split(".")[0]] = value
        conn.execute(text("UPDATE sqlguard_scim.groups SET display_name=:name,external_id=:external,attributes=CAST(:attrs AS JSONB),modified_at=now() WHERE id=:id"),
                     {"id": group_id, "name": name, "external": external, "attrs": json.dumps(attrs)})
        return _get_group(conn, text, group_id, os.getenv("SQLGUARD_SCIM_BASE_URL", "").rstrip("/") + "/scim/v2")


@router.delete("/Groups/{group_id}", status_code=204)
def delete_group(group_id: str, authorization: str | None = Header(default=None)):
    _authorize(authorization)
    with _connection(write=True) as (conn, text):
        result = conn.execute(text("DELETE FROM sqlguard_scim.groups WHERE id=:id"), {"id": group_id})
        if result.rowcount == 0:
            _error(404, "Group not found")
    return Response(status_code=204)
