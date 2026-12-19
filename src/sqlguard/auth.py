"""Enterprise identity integration helpers (OIDC, SAML 2.0 assertion parser, SCIM group roles)."""
from __future__ import annotations

import base64
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .exceptions import AuthorizationError


SAML_NS = {
    "samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
    "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
}


@dataclass
class EnterpriseIdentity:
    email: str
    provider: str
    groups: list[str] = field(default_factory=list)
    role: str = "analyst"
    workspace_id: str = "ws_default"


def parse_saml_assertion_claims(
    saml_response_b64: str,
    *,
    expected_audience: str | None = None,
    require_signed: bool = False,
) -> EnterpriseIdentity:
    """Parse a Base64-encoded SAML 2.0 Response and extract NameID + group attributes.

    Note: In production, pair this with XML signature verification (e.g., python3-saml / xmlsec)
    against the IdP's pinned X.509 certificate before trusting assertions.
    """
    try:
        raw_xml = base64.b64decode(saml_response_b64, validate=True)
        root = ET.fromstring(raw_xml)
    except Exception as exc:
        raise AuthorizationError(f"Invalid SAML response payload: {exc}", code="invalid_saml") from exc

    if require_signed and root.find(".//{http://www.w3.org/2000/09/xmldsig#}Signature") is None:
        raise AuthorizationError("SAML response is missing XML digital signature.", code="unsigned_saml")

    status_node = root.find(".//samlp:StatusCode", SAML_NS)
    if status_node is not None:
        val = status_node.attrib.get("Value", "")
        if val and not val.endswith(":Success"):
            raise AuthorizationError(f"SAML authentication failed: {val}", code="saml_auth_failed")

    conditions = root.find(".//saml:Conditions", SAML_NS)
    if conditions is not None:
        not_on_or_after = conditions.attrib.get("NotOnOrAfter")
        if not_on_or_after:
            exp = datetime.fromisoformat(not_on_or_after.replace("Z", "+00:00"))
            if datetime.now(timezone.utc) >= exp:
                raise AuthorizationError("SAML assertion has expired.", code="saml_expired")
        if expected_audience:
            audiences = [a.text for a in conditions.findall(".//saml:Audience", SAML_NS) if a.text]
            if expected_audience not in audiences:
                raise AuthorizationError("SAML assertion audience mismatch.", code="saml_audience_mismatch")

    name_id = root.find(".//saml:Subject/saml:NameID", SAML_NS)
    email = (name_id.text or "").strip().lower() if name_id is not None and name_id.text else ""
    if not email or "@" not in email:
        raise AuthorizationError("SAML assertion did not include a valid email NameID.", code="missing_saml_email")

    groups: list[str] = []
    for attr in root.findall(".//saml:Attribute", SAML_NS):
        aname = (attr.attrib.get("Name") or "").lower()
        if "group" in aname or "role" in aname:
            for val in attr.findall("saml:AttributeValue", SAML_NS):
                if val.text and val.text.strip():
                    groups.append(val.text.strip())

    role = "admin" if any(g.lower() in {"sqlguard-admins", "admin"} for g in groups) else "analyst"
    return EnterpriseIdentity(email=email, provider="saml2", groups=groups, role=role)
