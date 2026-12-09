"""Detectors that score enrolled process trees for suspicious behaviour.

Each detector runs inside the sensor pipeline after ``ProcessTree``,
``NetMap`` and ``Enrollment``, and turns low-level events into typed
findings that the reporting layer turns into ``agent-event`` payloads.
"""
