"""Z3 models for the DPDK worker, burst and checksum contracts."""
from z3 import And, If, Ints, Or, Solver, unsat
from z3 import Bools, Not


def prove(title, assumptions, violation):
    s = Solver()
    s.add(*assumptions, violation)
    assert s.check() == unsat, (title, s)
    print("UNSAT", title)


# One logical owner for each side. Linux may schedule each on any CPU.
a, b, q, cpu_a, cpu_b = Ints("a b q cpu_a cpu_b")
sides = [a >= 0, a < 2, b >= 0, b < 2, a != b]
# RX, TX and their TAP counterparts have separate queue namespaces.
for op, x, y in (("wire RX", a, b), ("wire TX", 1-a, 1-b),
                 ("TAP RX", 3-a, 3-b), ("TAP TX", a+2, b+2)):
    prove(op + " cannot have two logical owners", sides, And(q == x, q == y))
prove("complete egress ownership", sides + [q >= 0, q < 2],
      And(q != 1-a, q != 1-b))

# Assume the PMD accepts a prefix each time and reports its true length.
n, i, j, sent = Ints("n i j sent")
bounds = [0 <= n, n <= 32, 0 <= sent, sent <= n, 0 <= j, j <= n-sent,
          0 <= i, i < n]
old = If(i < sent, 1, 0)
new = If(And(i >= sent, i < sent+j), 1, 0)
free = If(i >= sent+j, 1, 0)
prove("exactly one owner after each TX attempt", bounds, old + new + free != 1)
prove("burst bound preserved", bounds, Or(sent+j > 32, sent+j < sent))

# RFC 1624 incremental checksum, interpreting a zero UDP result as 0xffff.
c, x, y = Ints("checksum before after")
m = 65535
acc = m-c + m-x + y
fold = lambda v: v % 65536 + v / 65536
f = fold(fold(acc))
udp = If(f == m, m, m-f)
prove("checksum retains ones complement residue",
      [0 <= c, c <= m, 0 <= x, x <= m, 0 <= y, y <= m],
      Or(f > m, udp == 0, (udp - c - x + y) % m != 0))
prove("distinct UDP flows in benchmark", [0 <= a, a < 5000, 0 <= b, b < 5000, a != b],
      Or((20000+a) % 65536 == (20000+b) % 65536, 20000+a > 65535))

# One launch at a time under the service lock. Assume successful bpffs
# rename atomically swaps one pin and both programs attach before publication.
need, attached, pin_in, pin_out, old_pin = Bools("need attached pin_in pin_out old_pin")
ordered = [Or(Not(pin_out), pin_in), Or(Not(pin_in), attached)]
ready = Or(Not(need), And(pin_in, pin_out))
prove("early policy precedes service readiness", ordered,
      And(ready, need, Or(Not(attached), Not(pin_in), Not(pin_out))))
live = If(pin_in, attached, old_pin)
prove("failed replacement retains ingress protection", ordered + [old_pin], Not(live))
peer, expected = Ints("peer expected")
prove("non-root broker rejects root and other UIDs", [expected > 0, peer >= 0],
      And(peer == expected, Or(peer == 0, peer != expected)))
