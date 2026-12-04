try:
    from .common import parser, print_result, request, run_script
except ImportError:
    from common import parser, print_result, request, run_script


def run_attack(args=None) -> str:
    p = parser("Flood the gateway with malformed requests")
    ns = p.parse_args(args)
    statuses = []
    for _ in range(30):
        response = request(
            "POST",
            ns.gateway_url.rstrip("/") + "/gateway/login",
            ns.timeout,
            content=b"{malformed",
            headers={"Content-Type": "application/json"},
        )
        statuses.append(response.status_code)
    blocked = any(code in (429, 403) for code in statuses)
    result = "BLOCKED" if blocked else "SUCCEEDED"
    print_result("flood", result, f"statuses={statuses[:20]}...")
    return result


def main() -> None:
    raise SystemExit(run_script("flood", run_attack))


if __name__ == "__main__":
    main()
