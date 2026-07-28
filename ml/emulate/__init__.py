"""Benign attack-behaviour emulation, for measuring detection.

    runner.py     performs safe, reversible emulations and records exact time windows
    evaluate.py   joins those windows against matrix.db -> real detection rate + latency
    techniques.py the emulations themselves, mapped to MITRE ATT&CK ids

No malware is downloaded, created or executed at any point. Every technique reproduces the
shape of an adversary action using ordinary Windows operations, and undoes itself.
"""
