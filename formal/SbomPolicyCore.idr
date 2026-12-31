module SbomPolicyCore

%default total

public export
data PolicyViolation
  = NegativeMetric
  | CriticalCveExceeded
  | HighCveExceeded
  | DeniedLicenseExceeded
  | UnpinnedDepsExceeded

public export
data PolicyDecision :
  (totalDeps : Integer) ->
  (crit : Integer) ->
  (high : Integer) ->
  (deniedLic : Integer) ->
  (unpinned : Integer) ->
  (maxCrit : Integer) ->
  (maxHigh : Integer) ->
  (maxDeniedLic : Integer) ->
  (maxUnpinned : Integer) ->
  Type where
  PolicyRejected :
    (reason : PolicyViolation) ->
    PolicyDecision totalDeps crit high deniedLic unpinned maxCrit maxHigh maxDeniedLic maxUnpinned
  PolicyApproved :
    (0 nonNegDeps : (totalDeps < 0) = False) ->
    (0 nonNegCrit : (crit < 0) = False) ->
    (0 nonNegHigh : (high < 0) = False) ->
    (0 nonNegLic : (deniedLic < 0) = False) ->
    (0 nonNegUnp : (unpinned < 0) = False) ->
    (0 okCrit : (crit <= maxCrit) = True) ->
    (0 okHigh : (high <= maxHigh) = True) ->
    (0 okLic : (deniedLic <= maxDeniedLic) = True) ->
    (0 okUnp : (unpinned <= maxUnpinned) = True) ->
    PolicyDecision totalDeps crit high deniedLic unpinned maxCrit maxHigh maxDeniedLic maxUnpinned

public export
decidePolicy :
  (totalDeps : Integer) ->
  (crit : Integer) ->
  (high : Integer) ->
  (deniedLic : Integer) ->
  (unpinned : Integer) ->
  (maxCrit : Integer) ->
  (maxHigh : Integer) ->
  (maxDeniedLic : Integer) ->
  (maxUnpinned : Integer) ->
  PolicyDecision totalDeps crit high deniedLic unpinned maxCrit maxHigh maxDeniedLic maxUnpinned
decidePolicy td c h dl u mc mh mdl mu with (td < 0) proof pTd
  decidePolicy td c h dl u mc mh mdl mu | True = PolicyRejected NegativeMetric
  decidePolicy td c h dl u mc mh mdl mu | False with (c < 0) proof pC
    decidePolicy td c h dl u mc mh mdl mu | False | True = PolicyRejected NegativeMetric
    decidePolicy td c h dl u mc mh mdl mu | False | False with (h < 0) proof pH
      decidePolicy td c h dl u mc mh mdl mu | False | False | True = PolicyRejected NegativeMetric
      decidePolicy td c h dl u mc mh mdl mu | False | False | False with (dl < 0) proof pDl
        decidePolicy td c h dl u mc mh mdl mu | False | False | False | True = PolicyRejected NegativeMetric
        decidePolicy td c h dl u mc mh mdl mu | False | False | False | False with (u < 0) proof pU
          decidePolicy td c h dl u mc mh mdl mu | False | False | False | False | True = PolicyRejected NegativeMetric
          decidePolicy td c h dl u mc mh mdl mu | False | False | False | False | False with (c <= mc) proof okC
            decidePolicy td c h dl u mc mh mdl mu | False | False | False | False | False | False = PolicyRejected CriticalCveExceeded
            decidePolicy td c h dl u mc mh mdl mu | False | False | False | False | False | True with (h <= mh) proof okH
              decidePolicy td c h dl u mc mh mdl mu | False | False | False | False | False | True | False = PolicyRejected HighCveExceeded
              decidePolicy td c h dl u mc mh mdl mu | False | False | False | False | False | True | True with (dl <= mdl) proof okDl
                decidePolicy td c h dl u mc mh mdl mu | False | False | False | False | False | True | True | False = PolicyRejected DeniedLicenseExceeded
                decidePolicy td c h dl u mc mh mdl mu | False | False | False | False | False | True | True | True with (u <= mu) proof okU
                  decidePolicy td c h dl u mc mh mdl mu | False | False | False | False | False | True | True | True | False = PolicyRejected UnpinnedDepsExceeded
                  decidePolicy td c h dl u mc mh mdl mu | False | False | False | False | False | True | True | True | True =
                    PolicyApproved pTd pC pH pDl pU okC okH okDl okU

clampScore : Integer -> Integer
clampScore s = if s < 0 then 0 else if s > 100 then 100 else s

public export
computeScore : Integer -> Integer -> Integer -> Integer -> Integer
computeScore crit high deniedLic unpinned =
  let pen = crit * 35 + high * 15 + deniedLic * 20 + unpinned * 2
  in clampScore (100 - pen)

scoreGrade : Integer -> String
scoreGrade s =
  if s >= 90 then "A"
  else if s >= 80 then "B"
  else if s >= 70 then "C"
  else if s >= 60 then "D"
  else "F"

violationCode : PolicyViolation -> String
violationCode NegativeMetric = "NEGATIVE_METRIC"
violationCode CriticalCveExceeded = "CRITICAL_CVE_EXCEEDED"
violationCode HighCveExceeded = "HIGH_CVE_EXCEEDED"
violationCode DeniedLicenseExceeded = "DENIED_LICENSE_EXCEEDED"
violationCode UnpinnedDepsExceeded = "UNPINNED_DEPS_EXCEEDED"

public export
evaluateSbomPolicyInt :
  Integer -> Integer -> Integer -> Integer -> Integer ->
  Integer -> Integer -> Integer -> Integer -> String
evaluateSbomPolicyInt td c h dl u mc mh mdl mu =
  let score = computeScore c h dl u
      grade = scoreGrade score
  in case decidePolicy td c h dl u mc mh mdl mu of
       PolicyApproved _ _ _ _ _ _ _ _ _ =>
         "PASS|" ++ show score ++ "|" ++ grade ++ "|OK"
       PolicyRejected reason =>
         "FAIL|" ++ show score ++ "|" ++ grade ++ "|" ++ violationCode reason
