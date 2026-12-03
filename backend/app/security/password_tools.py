import argparse
import getpass

import bcrypt


def generate_admin_password_hash(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a bcrypt hash for ADMIN_PASSWORD")
    parser.add_argument("--password", help="Password to hash; prompts securely when omitted")
    args = parser.parse_args()
    password = args.password if args.password is not None else getpass.getpass("Admin password: ")
    if len(password.encode("utf-8")) > 72:
        parser.error("Password must not exceed 72 bytes")
    print(generate_admin_password_hash(password))


if __name__ == "__main__":
    main()
