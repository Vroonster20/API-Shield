try:
    from .common import parser, print_result, request, run_script
except ImportError:
    from common import parser, print_result, request, run_script
import hmac
import hashlib


def run_attack(args=None) -> str:
    p = parser("Attempt to forge a gateway signature")
    ns = p.parse_args(args)
    body = b'{"username":"admin","password":"wrong"}'
    forged = hmac.new(b"", body, hashlib.sha256).hexdigest()
    response = request(
        "POST",
        ns.gateway_url.rstrip("/") + "/gateway/login",
        ns.timeout,
        content=body,
        headers={"Content-Type": "application/json", "Gateway-Signature": forged},
    )
    result = "SUCCEEDED" if 200 <= response.status_code < 300 else "BLOCKED"
    print_result("forge_signature", result, f"HTTP {response.status_code}")
    return result


def main() -> None:
    raise SystemExit(run_script("forge_signature", run_attack))


if __name__ == "__main__":
    main()
