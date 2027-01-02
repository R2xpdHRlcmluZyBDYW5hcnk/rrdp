"""Z3 proof obligations for the state machine, not a network order proof."""
from z3 import Not, Bool, BitVec, Extract, BitVecSort, Concat, Function, IntSort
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
    write = And(UGT(t, timestamp), Or(timestamp == zero, idle != zero))
    return If(write, t, timestamp), If(fresh, candidate, cpu)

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

# A scheduled move takes one vector from a shared CPU to a vacant CPU.
# Other vector placements and the allowed CPU set stay fixed.
src_count, dst_count, vector, peer, selected = Ints(
    'src_count dst_count vector peer selected')
target_free = And(dst_count == 0, dest < source)
prove('splitting a shared IRQ CPU strictly reduces collocated vector pairs',
      [move, gap > 0, target_free, src_count >= 2],
      (src_count-1)*(src_count-2) + (dst_count+1)*dst_count >=
      src_count*(src_count-1) + dst_count*(dst_count-1))
old_cpu, new_cpu, other_cpu = Ints('old_cpu new_cpu other_cpu')
def assigned(irq, cpu):
    return If(irq == selected, new_cpu, cpu)
prove('a single vector migration leaves every other vector in place',
      [selected == vector, peer != vector, old_cpu != new_cpu],
      Or(assigned(vector, old_cpu) != new_cpu, assigned(peer, other_cpu) != other_cpu))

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

# Induction over the remaining ordered rules of one packet. Its socket
# identity and policy bank are fixed. A cache hit holds the real value,
# including UID 0 or an unsuccessful cookie/cgroup lookup (ID 0).
running, packet_ok, is_local = [Bool('route_' + k) for k in ('active', 'basic', 'local')]
mask, packet_mark = BitVecs('rule_mask skb_mark', 32)
eligible = And(packet_ok, packet_mark & mask == mask)
reached = And(running, eligible, is_local)
eager_terms, needed, reads, invariants = [], [], [], []
for field in ('uid', 'comm', 'service'):
    want, known = Bool(field + '_want'), Bool(field + '_known')
    real, cached, target = BitVecs(field + '_real ' + field + '_cache ' + field + '_goal', 32)
    read = And(reached, want, Not(known))
    valid = Or(known, read)
    value = If(read, real, cached)
    invariant = Or(Not(known), cached == real)
    prove(field + ' cache invariant and no repeated or speculative read', [invariant],
          Or(And(valid, value != real), And(known, Not(valid)),
             And(read, Or(known, Not(want), Not(reached))),
             And(reached, want, Not(valid))))
    eager_terms.append(Or(Not(want), target == real))
    needed.append(want)
    reads.append(read)
    reached = And(reached, Or(Not(want), And(valid, value == target)))
    invariants.append(invariant)
plain = And(running, eligible, Not(Or(*needed)))
hit = Or(plain, reached)
eager_hit = And(running, eligible, Or(Not(Or(*needed)), And(is_local, *eager_terms)))
prove('lazy rule preserves eager first match and the continuation', invariants,
      Or(hit != eager_hit, If(hit, a, suffix) != If(eager_hit, a, suffix)))
prove('cached flow, earlier match, transit, field miss or plain mark/DSCP uses no identity',
      [Or(Not(running), Not(is_local), Not(eligible), plain)], Or(*reads))
prove('local mark bit suffices even with extra bits', invariants + [
      running, packet_ok, is_local, mask == 4096, packet_mark & 4096 != 0, Not(Or(*needed))],
      Or(Not(hit), Or(*reads)))

# An Ethernet frame starts with destination then source, six bytes each.
# The loader writes native u32 words and both consumers read the original
# bytes on the same target. Presence is independent of the address value.
header, pattern = BitVecs('ethernet_header ethernet_pattern', 96)
flags = BitVec('mac_set', 2)
ethernet, cached_header, load_ok = [Bool(k) for k in ('ethernet', 'cached_header', 'load_ok')]
want_src, want_dst = flags & 1 != 0, flags & 2 != 0
def mac_difference(start):
    delta = BitVecVal(0, 8)
    for i in range(start, start + 6):
        delta |= Extract(95 - i*8, 88 - i*8, header ^ pattern)
    return delta
src_equal = Extract(47, 0, header) == Extract(47, 0, pattern)
dst_equal = Extract(95, 48, header) == Extract(95, 48, pattern)
native = And(Or(Not(want_src), mac_difference(6) == 0),
             Or(Not(want_dst), mac_difference(0) == 0))
expected = And(Or(Not(want_src), src_equal), Or(Not(want_dst), dst_equal))
prove('exact MAC predicates preserve source, destination and wildcard semantics',
      [], native != expected)
read_mac = And(running, packet_ok, ethernet, flags != 0, Not(cached_header))
mac_ok = And(running, packet_ok, Or(flags == 0, And(ethernet, Or(cached_header, load_ok), native)))
prove('TCX and native Ethernet match agree when the header is readable',
      [ethernet, load_ok], mac_ok != And(running, packet_ok, expected))
prove('no MAC match without Ethernet, and no read for plain or cached rules',
      [], Or(And(mac_ok, flags != 0, Not(ethernet)),
             And(read_mac, Or(cached_header, flags == 0, Not(running), Not(packet_ok))),
             And(read_mac, Not(load_ok), mac_ok)))

# A hot bucket commits while holding the first lock. On the cold path,
# the candidate comes from a valid choice array outside the lock. A competing
# packet may finish before reacquisition. The second test is the commit point.
def needs_choice(stamp, t):
    return Or(stamp == zero, And(idle != zero, UGT(t, stamp), UGE(t-stamp, idle)))

cold = needs_choice(last, t1)
other_time, other_cpu = step(last, old, t2, c2)
linear_time = If(cold, other_time, last)
linear_cpu = If(cold, other_cpu, old)
ref_t, ref_c = step(linear_time, linear_cpu, t1, c1)
second = And(cold, needs_choice(other_time, t1))
# The immutable idle=0 mode only uses the timestamp as an occupied bit.
# In expiry mode the full maximum timestamp remains mandatory.
commit_t = If(And(UGT(t1, linear_time), Or(linear_time == zero, idle != zero)),
              t1, linear_time)
commit_cpu = If(second, c1, linear_cpu)
prove('lazy choice: serial commit, hit counter and timestamp', [],
      Or(second != needs_choice(linear_time, t1), commit_cpu != ref_c, commit_t != ref_t))
prove('lazy choice: refreshed bucket is not overwritten on reacquire',
      [cold, t2 != zero, UGE(t2, t1)], Or(second, commit_cpu != other_cpu))

# Every index in the immutable RPF decision array has been populated before
# attaching. bits encodes the route kind and its input interface comparison.
mode, kind, incoming, source_if = Ints('mode kind incoming source_if')
exists, local = Bool('exists'), Bool('local')
usable = And(exists, kind != 2, kind != 4)
bits = If(usable, If(incoming == source_if, 3, 1), 0)
table = [Or(mode == 0, And(mode == 1, bool(i & 1)),
            And(mode == 2, (i & 3) == 3)) for i in range(4)]
check = Or(*[And(bits == i, table[i]) for i in range(4)])
prove('RPF skip preserves strict, loose and off', [mode >= 0, mode <= 2],
      Or(local, check) != Or(local, mode == 0, check))

# One immutable routing snapshot per packet. Dynamic policy is only needed
# for admission (including onlink) or the forward direction without a fixed
# gateway. Replies consult the main table for the pre-NAT destination.
reply, unchanged, fixed, tun, admit, layers = [Bool(x) for x in
    ('reply', 'unchanged', 'fixed', 'tun', 'admit', 'layers')]
main, chosen_path, original_peer, gateway = BitVecs(
    'main chosen_path original_peer gateway', 128)
policy_path = If(layers, chosen_path, main)
peer = If(unchanged, main, original_peer)
eager = If(tun, 0, If(fixed, gateway, If(reply, peer, policy_path)))
late = And(Not(admit), Not(reply), Not(tun), Not(fixed), layers)
path = If(Or(And(admit, layers), late), chosen_path, main)
lazy = If(tun, 0, If(fixed, gateway, If(reply, If(unchanged, path, original_peer), path)))
prove('deferred policy and same-packet main path preserve next hop',
      [Not(And(admit, reply))], Or(lazy != eager, And(admit, path != policy_path)))

# The TCX main-table cache stores only successful lookups. A snapshot is
# immutable for a packet, and a slot belongs to the executing CPU. Model
# the snapshot as an arbitrary function of publication, family and address.
route_at = Function("route_at", BitVecSort(64), BitVecSort(32),
                    BitVecSort(128), IntSort())
published, saved = BitVecs("published saved", 64)
family, saved_family = BitVecs("family saved_family", 32)
addr, saved_addr = BitVecs("addr saved_addr", 128)
hit = And(published != 0, saved == published, saved_family == family,
          saved_addr == addr)
expected = route_at(published, family, addr)
stored = route_at(saved, saved_family, saved_addr)
prove('exact route cache preserves lookup under arbitrary slot collisions',
      [], If(hit, stored, expected) != expected)
prove('initial or recycled bank cannot reuse stale route',
      [Or(published == 0, published != saved)], hit)
lo, hi = BitVecs('revision_low revision_high', 32)
current = Concat(hi, lo)
advanced = Concat(If(lo == -1, hi + 1, hi), lo + 1)
prove('checked revision increment stays unique across low word carry',
      [current != -1], Or(advanced != current + 1, Not(UGT(advanced, current))))

# Direct reads address the same byte range as skb_load_bytes. The linear
# prefix is part of the skb, and a split or out-of-range header always
# delegates to the original helper. Model both as slices of the same skb.
off, width, linear, skb, byte = Ints('offset width linear skb byte')
bounds = [off >= 0, linear >= 0, linear <= skb,
          Or(*[width == n for n in (2, 8, 20, 40)])]
direct = And(off <= 4095, off + width <= linear)
prove('direct TCX header bytes are within both linear and full packet',
      bounds + [direct, byte >= 0, byte < width],
      Or(off + byte >= linear, off + byte >= skb))
prove('linear access or helper preserves read success',
      bounds, Or(direct, off + width <= skb) != (off + width <= skb))

# The two clearing ranges cover the entire private scratch record except cfg.
# Check any 8-byte aligned layout satisfying begin()'s compile-time guards.
pos, stale, config_byte = Ints('pos stale config_byte')
start, end, size = Ints('cfg_start cfg_end packet_size')
cfg = And(pos >= start, pos < end)
cleared = If(Or(pos/8 < start/8, pos/8 >= end/8), 0, stale)
prove('scratch after complete config copy has no stale bytes',
      [pos >= 0, pos < size, start >= 0, start < end, end <= size,
       start % 8 == 0, end % 8 == 0, size % 8 == 0],
      If(cfg, config_byte, cleared) != If(cfg, config_byte, 0))

# An event/overflow never applies a partial delta. In the absence of
# notifications, retries and periodic checks still force a full rescan.
listening, retry, event, overflow, valid = [Bool(k) for k in
    ('listening', 'retry', 'event', 'overflow', 'valid')]
age, active, staged = Ints('age active staged')
due = Or(Not(listening), retry, age >= 30000)
rescan = Or(due, And(listening, Or(event, overflow)))
after = If(And(rescan, valid), staged, active)
prove('resync on event, overflow, retry, fallback or deadline', [],
      Or(And(Not(rescan), Or(event, overflow, retry, Not(listening), age >= 30000)),
         And(Not(valid), after != active)))

# A CPU in the supported 16-bit list has exactly one 32-bit word and one
# bit. Induct over insertions, checking any queried CPU, including bit 31.
from z3 import LShR
add, query, before = BitVecs('rps_add rps_query rps_before', 32)
inserted = If(LShR(add, 5) == LShR(query, 5), before | (1 << (add & 31)), before)
bit = 1 << (query & 31)
prove('RPS insertion sets exactly the requested CPU across words', [],
      ((inserted & bit) != 0) != Or(add == query, (before & bit) != 0))

# Assume stable queue identity and atomic sysfs writes between check and
# write. A crash can leave any subset of the recorded batch applied.
saved, desired, external = BitVecs('rps_saved rps_desired rps_external', 32)
applied, replaced, edited = [Bool(n) for n in ('rps_applied','rps_replaced','rps_edited')]
live = If(Or(replaced, edited), external, If(applied, desired, saved))
restored = If(And(Not(replaced), live == desired, saved != desired), saved, live)
prove('RPS rollback restores any applied subset, including repeated recovery',
      [Not(replaced), Not(edited)], restored != saved)
prove('RPS rollback preserves new device or divergent administrator mask',
      [Or(replaced, And(edited, external != desired))], restored != external)

# For one capacity class, total is the sum of n spare scores. Each score
# lies between zero and the global peak. At least one class contains it.
n, peak, total, whole, rem = Ints('class_size peak total whole rem')
division = [n > 0, n <= 65536, peak > 0, peak <= 10240000,
            total >= 0, total <= n * peak, total == whole * peak + rem,
            rem >= 0, rem < peak]
count = whole + If(2 * rem >= peak, 1, 0)
prove('RPS class sum plus rounding bias fits u64', division,
      total + peak / 2 >= 2**64)
prove('RPS rounded count matches integer implementation', division,
      count != (total + peak / 2) / peak)
prove('RPS counts fit each class and keep a peak CPU class', division,
      Or(count < 0, count > n, And(total >= peak, count == 0)))
half = (n + 1) / 2
bounded = If(count < half, half, If(count > n - 1, n - 1, count))
retained = If(n == 1, 1, bounded)
prove('equal-capacity RPS keeps the single CPU or at least half a larger pool',
      division, Or(retained < 1, retained > n, 2 * retained < n,
                   And(n > 1, Or(half > n - 1, retained >= n))))
error = count * peak - total
prove('RPS mixed class rounding error at most half a slot', division,
      Or(2 * error > peak, 2 * error < -peak))

# An accepted remap is one step of the controller, starting with the
# whole allowed pool. The two sample decisions and deadline are arbitrary.
pool, current, proposed, previous = BitVecs('pool current proposed previous', 64)
now, deadline = Ints('now deadline')
accept = And(proposed == previous, proposed != current, now >= deadline,
             proposed & ~pool == 0, proposed != 0)
result = If(accept, proposed, current)
prove('RPS pool invariant, confirmation and cooldown',
      [current != 0, current & ~pool == 0],
      Or(result == 0, result & ~pool != 0,
         And(result != current, Or(now < deadline, previous != result))))

# Under the same queue ownership assumptions as initial activation, the
# journal records both masks before the first write, until the last commit.
next_mask, = BitVecs('rps_next', 32)
live = If(Or(replaced, edited), external, If(applied, next_mask, desired))
recover = If(And(Not(replaced), Or(live == desired, live == next_mask)), saved, live)
undo = If(And(Not(replaced), live == next_mask), desired, live)
prove('RPS interrupted remap recovers original or aborts to prior mask',
      [Not(replaced), Not(edited)], Or(recover != saved, undo != desired))
prove('RPS interrupted remap preserves a third mask or replaced device',
      [Or(replaced, And(edited, external != desired, external != next_mask))],
      Or(recover != external, undo != external))

prove('permanent assignment does not rewrite occupied buckets',
      [last != zero, idle == zero], time1 != last)

# Sampling does not fence future RX. For any participating interface a
# changed identity, missing counter or observed packet forbids a remap.
mapped, complete, repeated, same_id, stable, approval = [
    Bool('rps_' + k) for k in ('mapped', 'complete', 'repeated', 'same_id', 'stable', 'approval')]
remap = And(mapped, complete, same_id, stable, repeated, approval)
prove('no RPS change with traffic or an incomplete sample', [remap],
      Or(Not(mapped), Not(complete), Not(same_id), Not(stable), Not(repeated)))

# Model a single startup attempt. Each successful pin is a prerequisite
# for each guarded interface, and a changed ifindex fails confirmation.
early, present, pinned_in, pinned_out, confirmed, notified = [
    Bool('boot_' + k) for k in ('early','present','ingress','egress','confirmed','notified')]
protected = And(present, pinned_in, pinned_out, confirmed)
ready = And(notified, Or(Not(early), protected))
prove('no early interface readiness until both pins match', [early, ready], Not(protected))

# For any set of up to 63 ports, no required interface may bypass readiness.
from z3 import Array, BoolSort, Exists
required = Array('guard_required', IntSort(), BoolSort())
installed = Array('both_links_confirmed', IntSort(), BoolSort())
port, witness = Ints('port witness')
waiting_for_port = Exists([port], And(required[port], Not(installed[port])))
prove('all requested guards are installed before readiness',
      [Not(waiting_for_port), required[witness]], Not(installed[witness]))

# For a new flow admitted by the firewall, choose the first hit (0 means
# miss), then resolve direct against the original local port or the FIB.
hit, default, fib, original_port, bound = Ints('hit default fib original_port named')
local, known, usable = [Bool(s) for s in ('local_origin', 'known_route', 'port_up')]
choices = [0 <= hit, hit <= 64, 1 <= default, default <= 64, default != 63,
           0 <= fib, fib <= 62, 0 <= original_port, original_port <= 62]
action = If(hit == 0, default, hit)
exit_id = If(action != 64, action, If(local, original_port, If(known, fib, 65)))
result = If(And(usable, exit_id <= 62), exit_id, 65)
prove('local direct preserves the original kernel port',
      choices + [action == 64, usable, local], result != original_port)
prove('transit direct selects the resolved port regardless of ingress',
      choices + [action == 64, usable, known, Not(local)], result != fib)
prove('missing route, blocked traffic or unavailable exit never selects another port',
      choices + [Or(And(action == 64, Not(known), Not(local)), action == 63, Not(usable))],
      result != 65)
prove('named output including an ingress-capable port overrides the table',
      choices + [usable, bound == action, bound >= 1, bound <= 62], result != bound)
# The relay stores each selected ID plus one, with zero denoting disabled.
down, up, ingress, target = Ints('down_id up_id ingress_id target_id')
ids = [And(i >= 0, i <= 62) for i in (down, up, ingress, target)]
is_down = ingress + 1 == down + 1
proxy = Bool('explicit_proxy_entry')
answer = If(is_down, target + 1 == up + 1, proxy)
prove('relay direction works for any distinct IDs including zero',
      ids + [down != up, ingress != target],
      answer != If(ingress == down, target == up, proxy))

prior_stamp = If(UGT(t1, linear_time), t1, linear_time)
prove('lazy choice maintains expiry and occupancy of always-writing model', [],
      Or(And(idle != zero, prior_stamp != commit_t),
         (prior_stamp == zero) != (commit_t == zero),
         needs_choice(prior_stamp, t2) != needs_choice(commit_t, t2)))

# Each ingress cursor has its own lock. A claim and the subsequent slot
# commit are separate: a race can consume a ticket but never publish twice.
ticket, length = Ints('ticket length')
cycle = [length >= 1, length <= 65536, ticket >= 0, ticket < length]
after = If(ticket + 1 < length, ticket + 1, 0)
prove('ticket advances or wraps within the immutable table', cycle,
      Or(after < 0, after >= length, And(length > 1, after == ticket),
         (after == 0) != (ticket == length - 1)))
permanent = BitVecVal(1, 64)
mark, assigned = step(last, old, permanent, c1)
prove('permanent marker needs no clock sample', [idle == zero],
      Or(mark == zero, assigned != If(last == zero, c1, old),
         needs_choice(mark, t2)))

# Let scaled = 2*choices*prefix. The rounded prefix boundary end is the
# Euclidean quotient of (scaled + total - 1) by (2*total). Show that it
# includes exactly the tickets whose midpoint is strictly below prefix.
scaled, total, boundary, index = Ints('scaled total boundary index')
quotient = [total > 0, scaled >= 0, index >= 0,
            2*total*boundary <= scaled + total - 1,
            scaled + total - 1 < 2*total*(boundary+1)]
prove('interleaving keeps the exact stratified CPU quotas', quotient,
      (index < boundary) != ((2*index+1)*total < scaled))
prove('prefix arithmetic fits u64 for at most 2^32 distinct CPUs',
      [total > 0, total <= 10000 * 2**32, scaled <= 2 * 65536 * total],
      scaled + total >= 2**64)

# Model the projection of one validated session into the fields consumed
# by forwarding. This assumes the same live map record throughout track().
reply = Bool('tracked_reply')
session = Ints('generation nat output ip port')
original = Ints('zone source sport')
copied = list(session)
for i, src in enumerate(original):
    copied[i+2] = If(reply, src, copied[i+2])
projected = [session[0], session[1],
             If(reply, original[0], session[2]),
             If(reply, original[1], session[3]),
             If(reply, original[2], session[4])]
prove('session projection retains fragment identity and translation in both directions',
      [], Or(*[a != b for a,b in zip(copied, projected)]))

# Kernel egress policy model. A sockops call supplies a stable opcode and
# network namespace cookie. The TCP helper can fail without denying traffic.
op, owner, socket_ns = Ints('sockop owner socket_ns')
enabled = Bool('bbr_hook_attached')
apply_cc = And(enabled, Or(op == 4, op == 5), owner != 0, socket_ns == owner)
prove('BBR cannot cross namespaces or run on a non-establishment callback',
      [apply_cc], Or(owner == 0, socket_ns != owner, And(op != 4, op != 5)))
prove('both active and passive local establishment select BBR',
      [enabled, owner > 0, owner == socket_ns, Or(op == 4, op == 5)], Not(apply_cc))

# mq child indices are hexadecimal, bounded to 1..4095 by leaf().
i, j = Ints('mq_i mq_j')
prove('installed, restored and named mq handles cannot alias',
      [i >= 0, i <= 4095, j >= 0, j <= 4095],
      Or(0x4000+i == 0x5000+j, 0x4000+i == 0x7000, 0x5000+j == 0x7000,
         And(i != j, 0x4000+i == 0x4000+j)))
# A pre-written journal covers every slot. Model interruption before or
# after any change in a batch, assuming no other writer during each tc call.
count, done, prior_q, goal_q, external_q = Ints('queues done prior_q goal_q external_q')
other_writer = Bool('slot_or_device_replaced')
live_q = If(other_writer, external_q, If(i < done, goal_q, prior_q))
recover_q = If(And(Not(other_writer), live_q == goal_q), prior_q, live_q)
prove('every partial prefix recovers and foreign changes survive',
      [count > 0, i >= 0, i < count, done >= 0, done <= count],
      recover_q != If(other_writer, external_q, prior_q))

# An eligible IRQ candidate must be online, inside the service affinity
# and inside any explicit monitor selection. Induction over the minimum
# reduction shows adding any valid candidate never raises the chosen load.
auto_pool, online_cpu, service_cpu, listed_cpu, occupied, source_cpu = [
    Bool('candidate_' + key) for key in ('auto','online','service','listed','used','same')]
eligible_cpu = And(online_cpu, service_cpu, Or(auto_pool, listed_cpu),
                   Not(occupied), Not(source_cpu))
prove('IRQ target never escapes systemd or a narrower explicit CPU set',
      [eligible_cpu], Or(Not(service_cpu), And(Not(auto_pool), Not(listed_cpu)),
                         occupied, source_cpu, Not(online_cpu)))
current_min, candidate_load, prior_load = Ints('current_min candidate_load prior_load')
next_min = If(And(eligible_cpu, candidate_load < current_min), candidate_load, current_min)
prove('IRQ minimum remains no busier than any available sampled processor',
      [current_min <= prior_load],
      Or(next_min > prior_load, And(eligible_cpu, next_min > candidate_load)))
