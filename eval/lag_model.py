"""A declared simulation of S3 trail delivery, not a fitted AWS distribution."""


def arrival(ts, source, rng):
    if source == "cloudtrail":
        return ts + int(rng.triangular(60000, 570000, 270000))
    return ts
