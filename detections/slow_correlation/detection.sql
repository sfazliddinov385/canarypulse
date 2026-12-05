@sessions:day@
SELECT actor,evidence FROM signals WHERE linked=1 OR fanout+fingerprint+model_hit+sensitive_hit>={agreement}
