"""EMBER PE malware classification.

Pipeline:  download -> prepare -> train -> evaluate -> inference

Static analysis only. EMBER ships pre-extracted features, not executables: no malware is
downloaded, stored or run at any point.
"""
