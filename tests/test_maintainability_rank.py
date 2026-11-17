from pathlib import Path

from radon.metrics import mi_rank, mi_visit

_REPO_ROOT = Path(__file__).resolve().parent.parent
_PACKAGE = _REPO_ROOT / "guard"


def test_every_module_is_maintainability_rank_a() -> None:
    offenders = []
    for path in sorted(_PACKAGE.rglob("*.py")):
        score = mi_visit(path.read_text(), True)
        rank = mi_rank(score)
        if rank != "A":
            offenders.append(f"{path.relative_to(_REPO_ROOT)}: {rank} ({score:.2f})")

    assert not offenders, (
        "Modules below maintainability rank A "
        "(run `radon mi guard -s` for details):\n" + "\n".join(offenders)
    )
