"""Certbot dns-01 authenticator for All-Inkl (KAS)."""
from __future__ import annotations

import logging
from typing import Any, Callable

from certbot import errors
from certbot.plugins import dns_common

from certbot_dns_kas.kas_client import KasApiError, KasClient

logger = logging.getLogger(__name__)


class Authenticator(dns_common.DNSAuthenticator):
    """DNS Authenticator for All-Inkl (KAS).

    Solves dns-01 challenges by creating and removing TXT records through the
    KAS SOAP API.
    """

    description = "Obtain certificates using a DNS TXT record with All-Inkl (KAS)."

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._client: KasClient | None = None

    @classmethod
    def add_parser_arguments(
        cls, add: Callable[..., None], default_propagation_seconds: int = 120
    ) -> None:
        super().add_parser_arguments(add, default_propagation_seconds)
        add("credentials", help="All-Inkl KAS credentials INI file.")

    def more_info(self) -> str:
        return (
            "This plugin automates dns-01 challenges by managing TXT records "
            "through the All-Inkl KAS API."
        )

    def _setup_credentials(self) -> None:
        self.credentials = self._configure_credentials(
            "credentials",
            "All-Inkl KAS credentials INI file",
            {
                "user": "KAS username/login",
                "password": "KAS password",
            },
        )

    def _get_client(self) -> KasClient:
        if self._client is None:
            user = self.credentials.conf("user")
            password = self.credentials.conf("password")
            if not user or not password:
                raise errors.PluginError(
                    "All-Inkl KAS credentials are incomplete "
                    "(dns_kas_user / dns_kas_password missing or empty)."
                )
            self._client = KasClient(user, password)
        return self._client

    def _perform(self, domain: str, validation_name: str, validation: str) -> None:
        client = self._get_client()
        try:
            zone = client.resolve_zone(validation_name)
            record_name = client.record_name(validation_name, zone)

            # Idempotent: don't create an exact duplicate if a previous run or
            # retry already left this TXT record behind.
            for record in client.get_dns_records(zone):
                if (
                    record.get("record_name") == record_name
                    and record.get("record_type") == "TXT"
                    and record.get("record_data") == validation
                ):
                    logger.debug(
                        "TXT record for %s already present; skipping.", validation_name
                    )
                    return

            # Always add (never update): wildcard + apex certificates need two
            # TXT records sharing _acme-challenge.<domain> with different tokens.
            client.add_txt_record(zone, record_name, validation)
        except KasApiError as e:
            raise errors.PluginError(
                f"Error adding TXT record for {validation_name} via KAS: {e}"
            ) from e

    def _cleanup(self, domain: str, validation_name: str, validation: str) -> None:
        try:
            client = self._get_client()
            zone = client.resolve_zone(validation_name)
            record_name = client.record_name(validation_name, zone)

            # Match name + type + content so we only delete the exact record we
            # created (relevant when several _acme-challenge TXT records coexist).
            record_id = None
            for record in client.get_dns_records(zone):
                if (
                    record.get("record_name") == record_name
                    and record.get("record_type") == "TXT"
                    and record.get("record_data") == validation
                ):
                    record_id = record.get("record_id")
                    break

            if record_id:
                logger.info(
                    "Deleting TXT record for %s (ID: %s)", validation_name, record_id
                )
                client.delete_record(record_id)
            else:
                logger.warning(
                    "Could not find TXT record for %s to delete.", validation_name
                )
        except Exception as e:  # noqa: BLE001 - cleanup must never raise
            logger.warning("Failed to delete DNS record: %s", e)
