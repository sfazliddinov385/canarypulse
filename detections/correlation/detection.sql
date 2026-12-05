@sessions@
SELECT actor,evidence FROM signals WHERE trip=1 OR fanout+pivot_hit+cadence+pooled+fingerprint>={agreement}
