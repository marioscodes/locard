"""Laptop-side tools for the EDR work: recording automation and evaluation helpers.

Kept apart from `sentinel_edr/` on purpose: these never ship with the sensor. They still use only
the standard library (rule in AGENTS.md), so they run on a fresh clone with plain `python3`.
"""
