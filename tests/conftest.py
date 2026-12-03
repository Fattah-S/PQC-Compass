from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def example_path() -> Path:
    return ROOT / "examples" / "nile_bank.yaml"


@pytest.fixture
def example_later_path() -> Path:
    return ROOT / "examples" / "nile_bank_2027-06.yaml"
