"""DeepLog-style sequence anomaly detection.

Pipeline:  build_sequences -> train -> evaluate -> inference

An LSTM predicts the next event type from the previous N. Orderings it finds surprising are
candidate anomalies. No labels required.
"""
