module Bounds

let bound (x:nat{x <= 65535}) : Lemma
  (0 <= x * (65535 - x) /\ x * (65535 - x) <= 1073709056) =
  assert ((x - 32767) * (x - 32768) >= 0);
  assert (x * (65535 - x) == 1073709056 - (x - 32767) * (x - 32768))

let step (n:nat) (i:nat{i < n}) : Lemma
  (let width = if n - i >= 16 then 16 else 1 in
   i < i + width /\ i + width <= n /\ n - (i + width) < n - i) = ()
