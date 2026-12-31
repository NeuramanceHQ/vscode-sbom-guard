module SbomPolicyKernel

import SbomPolicyCore

%default total

export
evaluateSbomPolicy : Bits32 -> Bits32 -> Bits32 -> Bits32 -> Bits32 -> Bits32 -> Bits32 -> Bits32 -> Bits32 -> String
evaluateSbomPolicy td c h dl u mc mh mdl mu =
  evaluateSbomPolicyInt (cast td) (cast c) (cast h) (cast dl) (cast u) (cast mc) (cast mh) (cast mdl) (cast mu)
