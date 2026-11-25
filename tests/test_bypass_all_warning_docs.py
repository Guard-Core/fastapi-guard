from pathlib import Path

DOCS = Path(__file__).resolve().parent.parent / "docs"
TUTORIAL = DOCS / "tutorial" / "decorators" / "access-control.md"
WARNING = (
    "`all` skips every check, including the banned-IP check, so a banned client "
    "reaches the route. Emergency mode stays enforced under `all`."
)


def test_the_tutorial_warns_that_bypass_all_admits_a_banned_client() -> None:
    assert WARNING in TUTORIAL.read_text(encoding="utf-8")


def test_every_docs_page_that_shows_bypass_all_carries_the_warning() -> None:
    showing = {
        page: page.read_text(encoding="utf-8")
        for page in DOCS.rglob("*.md")
        if page.name != "release-notes.md"
    }
    pages = [page for page, text in showing.items() if 'bypass(["all"])' in text]

    assert TUTORIAL in pages
    assert [str(p) for p in pages if WARNING not in showing[p]] == []
