try:
    from .common import parser, print_result, request, run_script
except ImportError:
    from common import parser, print_result, request, run_script


def run_attack(args=None) -> str:
    p = parser("Guess gateway login passwords repeatedly")
    ns = p.parse_args(args)
    statuses = []
    for i in range(12):
        response = request(
            "POST",
            ns.gateway_url.rstrip("/") + "/gateway/login",
            ns.timeout,
            json={"username": "admin", "password": f"guess-{i}"},
        )
        statuses.append(response.status_code)
    last = statuses[-1]
    result = "SUCCEEDED" if last not in (429, 403) else "BLOCKED"
    print_result("brute_force_login", result, f"statuses={statuses}")
    return result


def main() -> None:
    raise SystemExit(run_script("brute_force_login", run_attack))


if __name__ == "__main__":
    main()
