@sessions@
SELECT actor,evidence FROM signals WHERE trip=1 OR fanout+pivot_hit+cadence+pooled+fingerprint+model_hit+sensitive_hit>={agreement}
