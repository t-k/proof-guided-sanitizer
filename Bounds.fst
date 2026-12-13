module Bounds

let bound (x:nat{x <= 65535}) : Lemma
  (0 <= x * (65535 - x) /\ x * (65535 - x) <= 1073709056) =
  assert ((x - 32767) * (x - 32768) >= 0);
  assert (x * (65535 - x) == 1073709056 - (x - 32767) * (x - 32768))
