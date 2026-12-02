"""Simple check printing homomorph candidates for a domain in offline and online modes."""

import sys

import populate_archive


def print_candidates(domain: str, *, online: bool, limit: int = 15) -> None:
    """Fetch and print homomorph candidates for ``domain`` in the selected mode."""
    mode_label = "ONLINE" if online else "OFFLINE"
    candidates = populate_archive.fetch_homomorphs(domain, online=online)

    print(f"\n=== [{mode_label}] {domain} ({len(candidates)} total found) ===")
    if not candidates:
        print("No candidates returned.")
        return

    for item in candidates[:limit]:
        print(
            f"  - {item['candidate']} | "
            f"technique={item['technique']} | "
            f"similarity={item['similarity']}"
        )
    if len(candidates) > limit:
        print(f"  ... ({len(candidates) - limit} more omitted)")


def main() -> None:
    """Run offline and online candidate checks for a domain."""
    domain = sys.argv[1] if len(sys.argv) > 1 else "example.example.com"
    limit = int(sys.argv[2]) if len(sys.argv) > 2 else 15

    print_candidates(domain, online=False, limit=limit)
    print_candidates(domain, online=True, limit=limit)


if __name__ == "__main__":
    main()