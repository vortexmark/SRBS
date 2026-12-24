"""The path guardrail. Run with:  pytest"""
import pytest

from modules.validator import PathValidator, SecurityException


def test_path_inside_the_sandbox_is_accepted():
    validator = PathValidator()
    inside = validator.sandbox_root / "documents" / "a.txt"
    assert validator.validate(inside) == inside


@pytest.mark.parametrize("path", ["../outside_file.txt", "/etc/hosts"])
def test_path_outside_the_sandbox_is_blocked(path):
    with pytest.raises(SecurityException):
        PathValidator().validate(path)
