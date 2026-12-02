"""End-to-end sample HTML test for load_nlp and check_NLP.run_nlp_check."""

from __future__ import annotations

from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
for folder in (HERE, HERE / "checks_tasks", HERE / "checks", HERE / "modules"):
    if folder.is_dir() and str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from check_NLP import run_nlp_check  # noqa: E402
from load_nlp import extract_html_text, load_model  # noqa: E402

ROOT_DOMAIN = "wikipedia.org"
CANDIDATE_DOMAIN = "wikipediia.org"

ROOT_CONTEXT = (
    "Free online encyclopedia maintained by a collaborative community with wiki articles "
    "and reference entries."
)
ROOT_KEYWORDS = [
    "wikipedia",
    "encyclopedia",
    "free",
    "online",
    "wiki",
    "articles",
    "community",
]

HTML_SIMILAR = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Wikipediia — Free Online Encyclopedia</title>
</head>
<body>
  <main>
    <h1>Wikipediia</h1>
    <p>
      Wikipediia is a free online encyclopedia where community contributors write and
      maintain reference articles in a wiki format.
    </p>
  </main>
</body>
</html>
"""

HTML_UNRELATED = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Crypto &amp; Casino Bonus Hub</title>
</head>
<body>
  <main>
    <h1>Instant Slot &amp; Token Rewards</h1>
    <p>Claim free spins, crypto airdrops, and VIP betting bonuses today.</p>
  </main>
</body>
</html>
"""

HTML_EMPTY = "<html><head><script>const x = 1;</script></head><body></body></html>"


def main() -> None:
    """Run sample HTML cases through load_nlp and check_NLP."""
    engine = load_model()
    try:
        cases = [
            ("similar_full_ref", HTML_SIMILAR, ROOT_CONTEXT, ROOT_KEYWORDS),
            ("unrelated_full_ref", HTML_UNRELATED, ROOT_CONTEXT, ROOT_KEYWORDS),
            ("similar_keywords_only", HTML_SIMILAR, "", ROOT_KEYWORDS),
            ("empty_page", HTML_EMPTY, ROOT_CONTEXT, ROOT_KEYWORDS),
        ]

        for label, html, ctx, kws in cases:
            extracted = extract_html_text(html, max_chars=4000)
            res = run_nlp_check(
                candidate=CANDIDATE_DOMAIN,
                root_domain=ROOT_DOMAIN,
                engine=engine,
                online=False,
                root_context=ctx,
                root_keywords=kws,
                candidate_html=html,
            )
            print(f"\n=== {label} ===")
            print("extracted_text:", repr(extracted))
            print("status:", res.status, "| score:", res.score, "| weight:", res.weight)
            print("details:", res.details)
    finally:
        engine.close()


if __name__ == "__main__":
    main()