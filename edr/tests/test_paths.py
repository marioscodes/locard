"""Tests for shared path and label helpers (P16 / D2)."""

from __future__ import annotations

import pytest

from locard._paths import (
    as_home_path,
    normalize_path,
    validate_home_relative,
    validate_label,
)


def test_paths_normalize_folds_leading_double_slash_and_as_home_path() -> None:
    assert normalize_path("//home/dev/.ssh/id_rsa") == "/home/dev/.ssh/id_rsa"
    assert normalize_path("///home/dev/./.aws//credentials") == "/home/dev/.aws/credentials"
    assert normalize_path("/home/dev/a/b/../c") == "/home/dev/a/c"

    assert as_home_path("/home/dev/.ssh/id_rsa") == "~/.ssh/id_rsa"
    assert as_home_path("/root/.aws/credentials") == "~/.aws/credentials"
    assert as_home_path("/home/dev/") is None
    assert as_home_path("/root/") is None
    assert as_home_path("/etc/passwd") is None

    assert validate_home_relative("~/.ssh/id_rsa") == "~/.ssh/id_rsa"
    assert validate_home_relative("~/./.aws//credentials") == "~/.aws/credentials"
    for bad in ("~/../etc/passwd", "~/..", "~/.", "~/", "/etc/passwd", "relative"):
        with pytest.raises(ValueError):
            validate_home_relative(bad)

    assert validate_label("aws_credentials_backup", max_len=40) == "aws_credentials_backup"
    for bad_label in ("", "a/b", "/leading"):
        with pytest.raises(ValueError):
            validate_label(bad_label)
    with pytest.raises(ValueError):
        validate_label("x" * 41, max_len=40)
