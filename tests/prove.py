"""Z3 proof obligations for the state machine, not a network order proof."""
from z3 import (And, BitVecs, BitVecVal, If, Ints, Or, Solver, UGT, UGE, unsat)

def prove(name, assumptions, violation):
    s = Solver()
    s.add(*assumptions, violation)
    result = s.check()
    if result != unsat:
        raise RuntimeError(f'{name}: {result} {s.model()}')
    print('UNSAT', name)

# XDP calls take a bucket spin lock. The state below is sampled under
# that lock. Clock reads can be in either order. A bucket's identity,
# the keyed packet fields, CPUMAP installation and program stay fixed.
zero = BitVecVal(0, 64)
last, t1, t2, idle = BitVecs('last t1 t2 idle', 64)
old, c1, c2 = Ints('old c1 c2')

def step(timestamp, cpu, t, candidate):
    fresh = Or(timestamp == zero, And(idle != zero, UGT(t, timestamp),
                                      UGE(t - timestamp, idle)))
    return If(UGT(t, timestamp), t, timestamp), If(fresh, candidate, cpu)

time1, dest1 = step(last, old, t1, c1)
time2, dest2 = step(time1, dest1, t2, c2)
prove('one-step monotonic timestamp', [], UGT(last, time1))
prove('initial assignment and competing writer', [last == zero, t1 != zero, idle == zero],
      Or(dest1 != c1, dest2 != c1))
prove('induction: any new load or IRQ decision preserves assigned destination',
      [last != zero, idle == zero], Or(dest1 != old, time1 == zero))
prove('no premature reassignment with opt-in expiry',
      [last != zero, idle != zero, Or(UGE(last, t1), UGT(idle, t1-last))], dest1 != old)

online, allowed, override = BitVecs('online allowed override', 64)
pool = online & allowed
prove('automatic set neither escapes nor omits allowed online CPUs', [],
      Or(pool & ~online != 0, pool & ~allowed != 0, (allowed & online) & ~pool != 0))
prove('explicit subset remains allowed', [override & ~pool == 0],
      Or(override & ~online != 0, override & ~allowed != 0))
source, dest, best, gap, threshold, streak, minimum, until, now = Ints(
    'source dest best gap threshold streak minimum until now')
move = And(now >= until, source >= threshold, source >= dest + gap, streak >= minimum)
prove('normal migration strictly improves sampled load and respects cooldown',
      [move, gap > 0, dest == best],
      Or(dest >= source, now < until, streak < minimum, best > source - gap))

# A reserved mark byte, no other writer. Prove the exact bitwise operations,
# including mark shifts other than the default and duplicated grants.
from z3 import LShR, ULE, Not, Bool
orig, route, shift = BitVecs('orig route shift',32)
first, back = Bool('first'), Bool('back')
reserved = 255 << shift
initial = (orig & ~reserved) | (route << shift)
stamp = initial | If(first,64 << shift,0) | If(back,128 << shift,0)
byte = LShR(stamp,shift) & 255
ok = [ULE(shift,24),UGE(route,1),ULE(route,62)]
prove('both admissions required, route and outside marks preserved',ok,
      Or((byte & 63) != route, (byte & 192 == 192) != And(first,back),
         (stamp & ~reserved) != (orig & ~reserved)))
prove('one direction repeated cannot authorize reverse traffic',ok+[Not(back)],
      LShR(stamp | (64 << shift),shift) & 192 == 192)


# Two successive rules followed by a symbolic suffix. Every condition that
# was omitted in the configuration is represented by a true predicate.
src, sport, dst, dport, proto, later = [Bool(k) for k in
    ('src','sport','dst','dport','proto','later')]
a, b, suffix = Ints('a b suffix')
match = And(src, sport, dst, dport, proto)
chosen = If(match, a, If(later,b,suffix))
prove('first matching endpoint rule wins even with overlapping later rules',
      [match,later],chosen != a)
prove('any failed conjunct falls through to remaining rules',
      [Not(match)], chosen != If(later,b,suffix))
