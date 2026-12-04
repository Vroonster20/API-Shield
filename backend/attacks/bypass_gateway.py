try:
    from .common import parser, print_result, request, run_script
except ImportError:
    from common import parser, print_result, request, run_script


def run_attack(args=None) -> str:
    p = parser("Call the target directly without a gateway signature")
    ns = p.parse_args(args)
    response = request(
        "GET",
        ns.target_url.rstrip("/") + "/orders",
        ns.timeout,
        params={"Customer ID": 579},
    )
    result = "SUCCEEDED" if 200 <= response.status_code < 300 else "BLOCKED"
    print_result("bypass_gateway", result, f"HTTP {response.status_code}")
    return result


def main() -> None:
    raise SystemExit(run_script("bypass_gateway", run_attack))


if __name__ == "__main__":
    main()
