try:
    from .common import parser, print_result, request, run_script
except ImportError:
    from common import parser, print_result, request, run_script
from app.security.signing import create_user_token


def run_attack(args=None) -> str:
    p = parser("Attempt to read another customer's orders")
    ns = p.parse_args(args)
    token = create_user_token("alice", 579)
    response = request(
        "GET",
        ns.gateway_url.rstrip("/") + "/gateway/orders",
        ns.timeout,
        params={"Customer ID": 580},
        headers={"Authorization": f"Bearer {token}"},
    )
    result = "SUCCEEDED" if 200 <= response.status_code < 300 else "BLOCKED"
    print_result("idor_orders", result, f"HTTP {response.status_code}")
    return result


def main() -> None:
    raise SystemExit(run_script("idor_orders", run_attack))


if __name__ == "__main__":
    main()
