"""Tests for dependency-aware GitHub baseline cache keys."""

from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]


def get_action_steps():
    action = yaml.safe_load(
        (ROOT / "action.yml").read_text(
            encoding="utf-8"
        )
    )

    return action["runs"]["steps"]


def get_step(name):
    return next(
        step for step in get_action_steps()
        if step.get("name") == name
    )


def test_restore_uses_dependency_aware_cache_namespace():
    step = get_step("Restore baseline cache")
    key = step["with"]["key"]

    assert key.startswith("infrascan-baseline-v2-")
    assert "${{ inputs.scanner }}" in key


def test_restore_prefix_does_not_match_legacy_cache():
    step = get_step("Restore baseline cache")

    prefix = step["with"]["restore-keys"].strip()

    assert prefix == (
        "infrascan-baseline-v2-"
        "${{ inputs.scanner }}-"
        "${{ github.base_ref }}-"
    )


def test_base_branch_save_matches_restore_key():
    restore = get_step("Restore baseline cache")
    save = get_step("Save baseline cache")

    assert restore["with"]["key"] == save["with"]["key"]


def test_default_branch_save_matches_restore_namespace():
    step = get_step("Save default-branch baseline cache")

    assert step["with"]["key"] == (
        "infrascan-baseline-v2-"
        "${{ inputs.scanner }}-"
        "${{ github.ref_name }}-"
        "${{ github.sha }}"
    )
