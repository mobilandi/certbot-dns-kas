import unittest
from unittest import mock

from certbot_dns_kas.dns_kas import Authenticator
from certbot_dns_kas.kas_client import KasApiError, KasClient


# --- Real KAS SOAP fixtures (trimmed) captured from a live account ---------

FAULT_ZONE_NOT_FOUND = b"""<?xml version="1.0" encoding="UTF-8"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/">
<SOAP-ENV:Body><SOAP-ENV:Fault><faultcode>SOAP-ENV:Server</faultcode>
<faultstring>zone_not_found</faultstring><faultactor>KasApi</faultactor>
<detail>or.at</detail></SOAP-ENV:Fault></SOAP-ENV:Body></SOAP-ENV:Envelope>"""

FAULT_FLOOD = b"""<?xml version="1.0" encoding="UTF-8"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/">
<SOAP-ENV:Body><SOAP-ENV:Fault><faultcode>SOAP-ENV:Server</faultcode>
<faultstring>flood_protection</faultstring><faultactor>KasApi</faultactor>
<detail>1.5</detail></SOAP-ENV:Fault></SOAP-ENV:Body></SOAP-ENV:Envelope>"""

# get_dns_settings success with two records (one A, one TXT).
DNS_SETTINGS_OK = b"""<?xml version="1.0" encoding="UTF-8"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/"
 xmlns:ns1="https://kasapi.kasserver.com/soap/KasApi.php"
 xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
 xmlns:xsd="http://www.w3.org/2001/XMLSchema"
 xmlns:ns2="http://xml.apache.org/xml-soap"
 xmlns:SOAP-ENC="http://schemas.xmlsoap.org/soap/encoding/"
 SOAP-ENV:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
<SOAP-ENV:Body><ns1:KasApiResponse><return xsi:type="ns2:Map">
<item><key xsi:type="xsd:string">Response</key><value xsi:type="ns2:Map">
<item><key xsi:type="xsd:string">KasFloodDelay</key><value xsi:type="xsd:int">2</value></item>
<item><key xsi:type="xsd:string">ReturnString</key><value xsi:type="xsd:string">TRUE</value></item>
<item><key xsi:type="xsd:string">ReturnInfo</key>
<value SOAP-ENC:arrayType="ns2:Map[2]" xsi:type="SOAP-ENC:Array">
<item xsi:type="ns2:Map">
<item><key xsi:type="xsd:string">record_name</key><value xsi:type="xsd:string"></value></item>
<item><key xsi:type="xsd:string">record_type</key><value xsi:type="xsd:string">A</value></item>
<item><key xsi:type="xsd:string">record_data</key><value xsi:type="xsd:string">1.2.3.4</value></item>
<item><key xsi:type="xsd:string">record_id</key><value xsi:type="xsd:string">111</value></item>
</item>
<item xsi:type="ns2:Map">
<item><key xsi:type="xsd:string">record_name</key><value xsi:type="xsd:string">_acme-challenge</value></item>
<item><key xsi:type="xsd:string">record_type</key><value xsi:type="xsd:string">TXT</value></item>
<item><key xsi:type="xsd:string">record_data</key><value xsi:type="xsd:string">tok123</value></item>
<item><key xsi:type="xsd:string">record_id</key><value xsi:type="xsd:string">222</value></item>
</item>
</value></item>
</value></item></return></ns1:KasApiResponse></SOAP-ENV:Body></SOAP-ENV:Envelope>"""

# get_domains success with a multi-label-TLD zone.
DOMAINS_OK = b"""<?xml version="1.0" encoding="UTF-8"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/"
 xmlns:ns1="https://kasapi.kasserver.com/soap/KasApi.php"
 xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
 xmlns:xsd="http://www.w3.org/2001/XMLSchema"
 xmlns:ns2="http://xml.apache.org/xml-soap"
 xmlns:SOAP-ENC="http://schemas.xmlsoap.org/soap/encoding/">
<SOAP-ENV:Body><ns1:KasApiResponse><return xsi:type="ns2:Map">
<item><key xsi:type="xsd:string">Response</key><value xsi:type="ns2:Map">
<item><key xsi:type="xsd:string">KasFloodDelay</key><value xsi:type="xsd:int">2</value></item>
<item><key xsi:type="xsd:string">ReturnString</key><value xsi:type="xsd:string">TRUE</value></item>
<item><key xsi:type="xsd:string">ReturnInfo</key>
<value SOAP-ENC:arrayType="ns2:Map[1]" xsi:type="SOAP-ENC:Array">
<item xsi:type="ns2:Map">
<item><key xsi:type="xsd:string">domain_name</key><value xsi:type="xsd:string">psycholab.or.at</value></item>
</item>
</value></item>
</value></item></return></ns1:KasApiResponse></SOAP-ENV:Body></SOAP-ENV:Envelope>"""

# A logical failure reported without a SOAP fault (ReturnString != TRUE).
RETURN_FALSE = b"""<?xml version="1.0" encoding="UTF-8"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/"
 xmlns:ns1="https://kasapi.kasserver.com/soap/KasApi.php"
 xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
 xmlns:xsd="http://www.w3.org/2001/XMLSchema"
 xmlns:ns2="http://xml.apache.org/xml-soap">
<SOAP-ENV:Body><ns1:KasApiResponse><return xsi:type="ns2:Map">
<item><key xsi:type="xsd:string">Response</key><value xsi:type="ns2:Map">
<item><key xsi:type="xsd:string">KasFloodDelay</key><value xsi:type="xsd:int">2</value></item>
<item><key xsi:type="xsd:string">ReturnString</key><value xsi:type="xsd:string">FALSE</value></item>
</value></item></return></ns1:KasApiResponse></SOAP-ENV:Body></SOAP-ENV:Envelope>"""


class ParseTest(unittest.TestCase):

    def test_parse_dns_settings(self):
        response = KasClient._parse(DNS_SETTINGS_OK)
        self.assertEqual(response["ReturnString"], "TRUE")
        records = response["ReturnInfo"]
        self.assertEqual(len(records), 2)
        txt = records[1]
        self.assertEqual(txt["record_name"], "_acme-challenge")
        self.assertEqual(txt["record_type"], "TXT")
        self.assertEqual(txt["record_data"], "tok123")
        self.assertEqual(txt["record_id"], "222")
        # empty record_name (apex) must parse to "" not None
        self.assertEqual(records[0]["record_name"], "")

    def test_parse_domains(self):
        response = KasClient._parse(DOMAINS_OK)
        self.assertEqual(response["ReturnInfo"][0]["domain_name"], "psycholab.or.at")

    def test_parse_fault_zone_not_found(self):
        with self.assertRaises(KasApiError) as ctx:
            KasClient._parse(FAULT_ZONE_NOT_FOUND)
        self.assertEqual(ctx.exception.code, "zone_not_found")


class ClientTest(unittest.TestCase):

    def _client(self):
        return KasClient("user", "pass", session=mock.MagicMock())

    def test_resolve_zone_multilabel_tld(self):
        c = self._client()
        c._domains_cache = [{"domain_name": "psycholab.or.at"}, {"domain_name": "other.de"}]
        self.assertEqual(
            c.resolve_zone("_acme-challenge.psycholab.or.at"), "psycholab.or.at")

    def test_resolve_zone_longest_match(self):
        c = self._client()
        c._domains_cache = [{"domain_name": "example.com"},
                            {"domain_name": "sub.example.com"}]
        self.assertEqual(
            c.resolve_zone("_acme-challenge.sub.example.com"), "sub.example.com")

    def test_resolve_zone_no_match(self):
        c = self._client()
        c._domains_cache = [{"domain_name": "example.com"}]
        with self.assertRaises(KasApiError):
            c.resolve_zone("_acme-challenge.nope.org")

    def test_record_name(self):
        self.assertEqual(
            KasClient.record_name("_acme-challenge.psycholab.or.at", "psycholab.or.at"),
            "_acme-challenge")
        self.assertEqual(
            KasClient.record_name("_acme-challenge.sub.example.com", "example.com"),
            "_acme-challenge.sub")

    def test_request_retries_on_flood(self):
        c = self._client()
        c._session.post.side_effect = [
            mock.Mock(content=FAULT_FLOOD),
            mock.Mock(content=DNS_SETTINGS_OK),
        ]
        with mock.patch("certbot_dns_kas.kas_client.time.sleep"):
            response = c._request("get_dns_settings", {"zone_host": "x."})
        self.assertEqual(response["ReturnString"], "TRUE")
        self.assertEqual(c._session.post.call_count, 2)

    def test_request_raises_on_return_false(self):
        c = self._client()
        c._session.post.return_value = mock.Mock(content=RETURN_FALSE)
        with mock.patch("certbot_dns_kas.kas_client.time.sleep"):
            with self.assertRaises(KasApiError) as ctx:
                c._request("add_dns_settings", {})
        self.assertEqual(ctx.exception.code, "api_error")

    def test_get_dns_records_parses(self):
        c = self._client()
        c._session.post.return_value = mock.Mock(content=DNS_SETTINGS_OK)
        with mock.patch("certbot_dns_kas.kas_client.time.sleep"):
            records = c.get_dns_records("example.com")
        self.assertEqual(records[1]["record_id"], "222")


class AuthenticatorTest(unittest.TestCase):

    def setUp(self):
        super().setUp()
        self.config = mock.MagicMock(dns_kas_credentials="path/to/credentials.ini")
        self.auth = Authenticator(self.config, "dns-kas")

        self.mock_client = mock.MagicMock()
        self.mock_client.resolve_zone.return_value = "example.com"
        self.mock_client.record_name.return_value = "_acme-challenge"
        self.auth._client = self.mock_client

    def test_perform_adds_when_absent(self):
        self.mock_client.get_dns_records.return_value = []
        self.auth._perform("example.com", "_acme-challenge.example.com", "tok")
        self.mock_client.add_txt_record.assert_called_once_with(
            "example.com", "_acme-challenge", "tok")

    def test_perform_idempotent_when_present(self):
        self.mock_client.get_dns_records.return_value = [
            {"record_name": "_acme-challenge", "record_type": "TXT",
             "record_data": "tok", "record_id": "5"},
        ]
        self.auth._perform("example.com", "_acme-challenge.example.com", "tok")
        self.mock_client.add_txt_record.assert_not_called()

    def test_cleanup_found(self):
        self.mock_client.get_dns_records.return_value = [
            {"record_name": "_acme-challenge", "record_type": "MX",
             "record_data": "tok", "record_id": "99"},
            {"record_name": "_acme-challenge", "record_type": "TXT",
             "record_data": "tok", "record_id": "123"},
        ]
        self.auth._cleanup("example.com", "_acme-challenge.example.com", "tok")
        self.mock_client.delete_record.assert_called_once_with("123")

    def test_cleanup_not_found(self):
        self.mock_client.get_dns_records.return_value = []
        self.auth._cleanup("example.com", "_acme-challenge.example.com", "tok")
        self.mock_client.delete_record.assert_not_called()


if __name__ == "__main__":
    unittest.main()
