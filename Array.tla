---- MODULE Array ----
EXTENDS Naturals
VARIABLES n, i, written
Init == n \in 0..17 /\ i = 0 /\ written = {}
Next == IF i < n THEN /\ i' = i + 1
                       /\ written' = written \cup {i}
                       /\ UNCHANGED n
        ELSE UNCHANGED <<n,i,written>>
Prefix == i <= n /\ written = {j \in 0..n : j < i}
====
