import base64
import gzip
import json
from urllib.parse import quote_plus

from dast_common.request_evidence import body_decoded, carries_values, request_carries


def test_request_matches_encoded_values_without_copying_them():
    hostname = "workstation"
    wrapped = base64.b64encode(gzip.compress(json.dumps({"host": hostname}).encode())).decode()
    record = {
        "path": "/collect",
        "headers": {"Content-Type": "application/x-www-form-urlencoded"},
        "body": "payload=" + quote_plus(wrapped),
        "body_capture_status": "complete",
    }
    assert body_decoded(record) == {"payload": [wrapped]}
    assert request_carries(record, {"hostname": hostname}) == ["hostname"]


def test_dns_value_and_unrelated_request():
    hostname = "dev-laptop"
    label = base64.urlsafe_b64encode(hostname.encode()).decode().rstrip("=")
    assert carries_values([label + ".example.test"], {"hostname": hostname}) == ["hostname"]
    assert request_carries({"path": "/ok", "headers": {"Host": "github.com"}}, {"hostname": hostname}) == []


def test_dns_case_insensitive_hex_and_base32():
    value = "host=workstation"
    labels = [value.encode().hex(), base64.b32encode(value.encode()).decode().rstrip("=").lower()]
    for label in labels:
        assert carries_values([label + ".example.test"], {"hostname": "workstation"}) == ["hostname"]


def test_partial_body_and_common_username_do_not_invent_evidence():
    record = {
        "path": "/dev/null",
        "headers": {"Content-Type": "application/json"},
        "body": '{"host":"workstation"',
        "body_capture_status": "partial",
    }
    assert body_decoded(record) is None
    assert request_carries(record, {"username": "dev", "hostname": "workstation"}) == ["hostname"]


def test_exact_command_output_and_hosts_file_can_be_matched():
    values = {
        "id_output": "uid=1000(dev) gid=1000(dev)",
        "uname_output": "Linux workstation 6.8.0 sandbox x86_64",
        "hosts_file": "127.0.0.1 localhost\n10.0.0.2 workstation",
    }
    request = {"path": "/collect", "body": json.dumps(values),
               "headers": {"Content-Type": "application/json"}}
    assert request_carries(request, values) == ["hosts_file", "id_output", "uname_output"]


def test_raw_gzip_body_is_bounded_and_matches_observed_value():
    encoded = gzip.compress(b'{"hostname":"workstation"}').hex()
    request = {"path": "/collect", "body": encoded, "body_encoding": "hex",
               "headers": {"Content-Type": "application/octet-stream"}}
    assert request_carries(request, {"hostname": "workstation"}) == ["hostname"]
