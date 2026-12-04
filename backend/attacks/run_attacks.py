import argparse
import importlib


ATTACKS = (
    ("forge_signature", "forge_signature"),
    ("bypass_gateway", "bypass_gateway"),
    ("replay", "replay"),
    ("idor_orders", "idor_orders"),
    ("brute_force_login", "brute_force_login"),
    ("flood", "flood"),
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the API-Shield attack suite")
    parser.add_argument("--gateway-url", default="http://127.0.0.1:8000")
    parser.add_argument("--target-url", default="http://127.0.0.1:8001")
    parser.add_argument("--timeout", type=float, default=3.0)
    args = parser.argv if hasattr(parser, "argv") else parser.parse_args()
    prefix = [
        "--gateway-url",
        args.gateway_url,
        "--target-url",
        args.target_url,
        "--timeout",
        str(args.timeout),
    ]
    for module_name, _ in ATTACKS:
        module = importlib.import_module(f"attacks.{module_name}")
        try:
            module.run_attack(prefix)
        except RuntimeError as exc:
            print(f"{module_name}: ERROR - {exc}")


if __name__ == "__main__":
    main()
