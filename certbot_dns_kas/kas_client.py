"""Minimal standalone client for the All-Inkl KAS SOAP API.

The KAS API is a small SOAP-RPC/encoded endpoint. We build the request envelope
by hand and parse the inline ``Map``/``Array`` response with the standard
library only, so the plugin needs neither ``kasserver`` nor ``zeep``/``lxml``
(and avoids zeep's runtime fetch of an external XML schema).

Only the request types the certbot plugin needs are implemented:
``get_domains``, ``get_dns_settings``, ``add_dns_settings``,
``delete_dns_settings``.
"""
from __future__ import annotations

import json
import logging
import math
import time
from typing import Any
from xml.etree import ElementTree as ET
from xml.sax.saxutils import escape as xml_escape

import requests

logger = logging.getLogger(__name__)

_XSI_TYPE = "{http://www.w3.org/2001/XMLSchema-instance}type"


def _local(tag: str) -> str:
    """Return the local part of a Clark-notation ``{ns}tag``."""
    return tag.rsplit("}", 1)[-1]


class KasApiError(Exception):
    """Raised on a KAS SOAP fault, a transport error or a logical failure."""

    def __init__(self, code: str, detail: str | None = None) -> None:
        self.code = code
        self.detail = detail
        super().__init__(code if not detail else f"{code} ({detail})")


class KasClient:
    """Talks to the All-Inkl KAS API over SOAP without zeep."""

    ENDPOINT = "https://kasapi.kasserver.com/soap/KasApi.php"
    SOAP_ACTION = "urn:xmethodsKasApi#KasApi"
    _ENVELOPE = (
        "<?xml version='1.0' encoding='utf-8'?>"
        '<soap-env:Envelope xmlns:soap-env="http://schemas.xmlsoap.org/soap/envelope/">'
        "<soap-env:Body>"
        '<ns0:KasApi xmlns:ns0="urn:xmethodsKasApi"><Params>{params}</Params></ns0:KasApi>'
        "</soap-env:Body></soap-env:Envelope>"
    )

    def __init__(
        self,
        user: str,
        password: str,
        session: requests.Session | None = None,
        timeout: int = 30,
        max_flood_retries: int = 5,
    ) -> None:
        self._user = user
        self._password = password
        self._session = session or requests.Session()
        self.timeout = timeout
        self.max_flood_retries = max_flood_retries
        # KAS tells us how long to wait before the next request (flood
        # protection); we honour it across calls on this instance.
        self._flood_delay = 0.0
        self._domains_cache: list[dict[str, Any]] | None = None

    # -- high-level API -------------------------------------------------

    def get_domains(self) -> list[dict[str, Any]]:
        """List the domains/zones hosted in this KAS account (cached)."""
        if self._domains_cache is None:
            info = self._request("get_domains", {}).get("ReturnInfo")
            self._domains_cache = info if isinstance(info, list) else []
        return self._domains_cache

    def get_dns_records(self, zone: str) -> list[dict[str, Any]]:
        """Return all DNS records for a zone (always fresh)."""
        info = self._request(
            "get_dns_settings", {"zone_host": zone.rstrip(".") + "."}
        ).get("ReturnInfo")
        return info if isinstance(info, list) else []

    def add_txt_record(self, zone: str, record_name: str, record_data: str) -> None:
        """Create a TXT record (always additive, never an update)."""
        self._request(
            "add_dns_settings",
            {
                "zone_host": zone.rstrip(".") + ".",
                "record_name": record_name,
                "record_type": "TXT",
                "record_data": record_data,
                "record_aux": "0",
            },
        )

    def delete_record(self, record_id: str) -> None:
        """Delete a DNS record by its KAS record id."""
        self._request("delete_dns_settings", {"record_id": record_id})

    def resolve_zone(self, fqdn: str) -> str:
        """Resolve the hosted zone for an FQDN via the account's domain list.

        Picks the longest hosted domain that is a suffix of the FQDN, so it
        works for any TLD depth (``.de``, ``.or.at``, ``.co.uk`` …) without
        guessing zone boundaries.
        """
        name = fqdn.rstrip(".")
        best: str | None = None
        for domain in self.get_domains():
            zone = (domain.get("domain_name") or "").rstrip(".")
            if not zone:
                continue
            if (name == zone or name.endswith("." + zone)) and (
                best is None or len(zone) > len(best)
            ):
                best = zone
        if best is None:
            raise KasApiError(
                "zone_not_found", f"no hosted KAS domain matches '{fqdn}'"
            )
        return best

    @staticmethod
    def record_name(fqdn: str, zone: str) -> str:
        """Return the record name (prefix) of an FQDN relative to its zone."""
        name = fqdn.rstrip(".")
        zone = zone.rstrip(".")
        if name == zone:
            return ""
        suffix = "." + zone
        if name.endswith(suffix):
            return name[: -len(suffix)]
        return name

    # -- transport ------------------------------------------------------

    def _request(self, request_type: str, params: dict[str, Any]) -> dict[str, Any]:
        """Send one KAS request, handle flood protection, return Response map."""
        payload = json.dumps(
            {
                "KasUser": self._user,
                "KasAuthType": "plain",
                "KasAuthData": self._password,
                "KasRequestType": request_type,
                "KasRequestParams": params,
            }
        )
        body = self._ENVELOPE.format(params=xml_escape(payload)).encode("utf-8")
        headers = {
            "Content-Type": "text/xml; charset=utf-8",
            "SOAPAction": f'"{self.SOAP_ACTION}"',
        }

        flood_attempts = 0
        while True:
            if self._flood_delay:
                time.sleep(self._flood_delay)
            try:
                resp = self._session.post(
                    self.ENDPOINT, data=body, headers=headers, timeout=self.timeout
                )
            except requests.RequestException as exc:
                raise KasApiError("request_failed", str(exc)) from exc

            try:
                response = self._parse(resp.content)
            except KasApiError as exc:
                if (
                    exc.code == "flood_protection"
                    and flood_attempts < self.max_flood_retries
                ):
                    flood_attempts += 1
                    wait = math.ceil(_to_float(exc.detail, 1.0))
                    logger.warning("Hit KAS flood protection, retrying in %ds", wait)
                    time.sleep(wait)
                    continue
                raise

            self._flood_delay = _to_float(response.get("KasFloodDelay"), self._flood_delay)

            # Logical failure reported without a SOAP fault.
            return_string = response.get("ReturnString")
            if return_string is not None and return_string != "TRUE":
                raise KasApiError("api_error", str(return_string))

            return response

    @classmethod
    def _parse(cls, content: bytes) -> dict[str, Any]:
        """Parse a KAS SOAP response into its Response map, or raise on fault."""
        try:
            root = ET.fromstring(content)
        except ET.ParseError as exc:
            raise KasApiError("invalid_response", str(exc)) from exc

        fault = _find_local(root, "Fault")
        if fault is not None:
            code = _text_of_local(fault, "faultstring") or "unknown_fault"
            raise KasApiError(code, _text_of_local(fault, "detail"))

        ret = _find_local(root, "return")
        if ret is None:
            raise KasApiError("invalid_response", "no <return> element in KAS response")

        parsed = _parse_value(ret)
        response = parsed.get("Response") if isinstance(parsed, dict) else None
        if not isinstance(response, dict):
            raise KasApiError("invalid_response", "missing Response map in KAS response")
        return response


# -- module-level XML helpers ------------------------------------------

def _parse_value(el: ET.Element) -> Any:
    """Recursively convert a SOAP-encoded value element to a Python object."""
    # xsi:type carries a prefixed QName like "ns2:Map" / "SOAP-ENC:Array".
    xtype = el.get(_XSI_TYPE, "").split(":")[-1]
    if xtype == "Map":
        result: dict[str, Any] = {}
        for item in el:
            if _local(item.tag) != "item":
                continue
            key_el = val_el = None
            for child in item:
                if _local(child.tag) == "key":
                    key_el = child
                elif _local(child.tag) == "value":
                    val_el = child
            if key_el is None:
                continue
            result[key_el.text or ""] = _parse_value(val_el) if val_el is not None else None
        return result
    if xtype == "Array":
        return [_parse_value(item) for item in el if _local(item.tag) == "item"]
    # Scalar (xsd:string, xsd:int, ...): keep as text; consumers compare strings.
    return el.text if el.text is not None else ""


def _find_local(root: ET.Element, name: str) -> ET.Element | None:
    """Find the first element (incl. root) whose local tag name matches."""
    if _local(root.tag) == name:
        return root
    for el in root.iter():
        if _local(el.tag) == name:
            return el
    return None


def _text_of_local(parent: ET.Element, name: str) -> str | None:
    el = _find_local(parent, name)
    return el.text if el is not None else None


def _to_float(value: Any, default: float = 0.0) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return default
