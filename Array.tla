---- MODULE Array ----
EXTENDS Naturals
VARIABLES n, i, written
Init == n \in 0..49 /\ i = 0 /\ written = {}
Step == IF n - i >= 16 THEN 16 ELSE 1
Next == IF i < n THEN /\ i' = i + Step
                       /\ written' = written \cup (i..(i + Step - 1))
                       /\ UNCHANGED n
        ELSE UNCHANGED <<n,i,written>>
Prefix == i <= n /\ written = {j \in 0..n : j < i}
====
