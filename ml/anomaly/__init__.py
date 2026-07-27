"""Personalised behavioural anomaly detection.

Pipeline:  build_dataset -> train -> evaluate -> inference

Trains on your own machine's event history with no labels: the model learns the shape of
your ordinary 5-minute windows and scores departures from it.
"""
