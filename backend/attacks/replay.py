import hashlib
import hmac
import json

try:
    from .common import parser, print_result, request, run_script
except ImportError:
    from common import parser, print_result, request, run_script


def run_attack(args=None) -> str:
    p = parser("Capture and resend a signed target request")
    ns = p.parse_args(args)
    body = b""
    signature = hmac.new(bytes.fromhex("ab" * 32), body, hashlib.sha256).hexdigest()
    headers = {"Gateway-Signature": signature}
    first = request(
        "GET",
        ns.target_url.rstrip("/") + "/orders",
        ns.timeout,
        params={"Customer ID": 579},
        headers=headers,
    )
    second = request(
        "GET",
        ns.target_url.rstrip("/") + "/orders",
        ns.timeout,
        params={"Customer ID": 579},
        headers=headers,
    )
    result = "SUCCEEDED" if 200 <= second.status_code < 300 else "BLOCKED"
    print_result("replay", result, f"first HTTP {first.status_code}, replay HTTP {second.status_code}")
    return result


def main() -> None:
    raise SystemExit(run_script("replay", run_attack))


if __name__ == "__main__":
    main()
