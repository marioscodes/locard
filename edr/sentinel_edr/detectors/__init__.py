"""Detectors that score enrolled process trees for suspicious behaviour.

Each detector runs inside the sensor pipeline after ``ProcessTree`` (T2-T4),
``NetMap`` (T5) and ``Enrollment`` (T9), and turns low-level events into typed
findings that the reporting layer (T7) turns into ``agent-event`` payloads.
"""
