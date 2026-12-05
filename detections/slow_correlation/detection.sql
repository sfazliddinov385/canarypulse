@sessions:day@
SELECT actor,evidence FROM signals WHERE fanout+pooled+fingerprint+model_hit+sensitive_hit>={agreement}
