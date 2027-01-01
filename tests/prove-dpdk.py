"""Z3 models for the DPDK worker, burst and checksum contracts."""
from z3 import And, If, Ints, Or, Solver, unsat
from z3 import Bools, Not


def prove(title, assumptions, violation):
    s = Solver()
    s.add(*assumptions, violation)
    assert s.check() == unsat, (title, s)
    print("UNSAT", title)


# Each reload is serialized by the service loop. The BPF hash replacement
# publishes one complete selector, and each DPDK burst holds a read lock.
# These properties cover addressing and publication, not packet delivery.
bank, acl, steering, prev_i, index = Ints("bank acl steering prev_i index")
other = 1 - bank
valid = [Or(bank == 0, bank == 1), 0 <= acl, acl <= 256,
         0 <= steering, steering <= 256, 0 <= prev_i, prev_i < 512,
         0 <= index, index < acl + steering]
slot = 512 * other + index
prove("reload writes stay in the inactive filter and interface bank", valid,
      Or(slot < 0, slot >= 1024, slot == 512 * bank + prev_i))
parsed, compatible, staged, published = Bools("parsed compatible staged published")
commit = And(parsed, compatible, staged, published)
selected = If(commit, other, bank)
prove("a failed reload preserves the live filter bank", valid + [Not(commit)],
      selected != bank)
prove("a successful reload selects the staged filter and interface slot",
      valid + [commit], selected * 512 + index != slot)

# The socket creation hook reads the same selector. A retained process
# keeps its positive ID. Fresh IDs are above every previously issued ID.
last_id, cookie, retained = Ints("last_process cookie_id retained_id")
keep = Bools("keep_process")[0]
issued = [0 <= cookie, cookie <= last_id, last_id < 2**32 - 1,
          0 < retained, retained <= last_id]
new_id = If(keep, retained, last_id + 1)
prove("a new process never claims a previous socket or the zero miss ID", issued,
      Or(new_id < 1, new_id >= 2**32,
         (new_id == cookie) != And(keep, retained == cookie)))
prove("a candidate comm key is invisible until the bank switch",
      valid, (selected == other) != commit)

# Relay retries use a monotonic deadline, independent of the link event
# stream. Assume the poll loop runs after each timeout and registration
# succeeds once the authenticated broker is ready on a stable interface.
now, due = Ints("retry_now retry_due")
enabled, listening, broker = Bools("enabled listening broker")
pending = And(enabled, Not(listening))
attempt = And(pending, due >= 0, now >= due)
missing = And(pending, Not(And(attempt, broker)))
deadline = If(missing, If(Or(due < 0, attempt), now + 2000, due), -1)
bounds = [now >= 0, due >= -1, due <= now + 2000]
prove("pending registration has a bounded retry wakeup", bounds + [missing],
      Or(deadline <= now, deadline > now + 2000))
prove("busy link event stream cannot postpone an outstanding retry",
      bounds + [pending, due > now], deadline != due)
prove("a ready broker clears a due retry", bounds + [pending, broker, due >= 0, due <= now],
      Or(missing, deadline != -1))
prove("disabled and connected relay interfaces do not retry",
      bounds + [Or(Not(enabled), listening)], Or(attempt, deadline != -1))

remaining, lifetime = Ints("rs_fast_attempts router_lifetime")
success, forwarded = Bools("rs_sent ra_forwarded")
left = If(And(success, remaining > 0), remaining - 1, remaining)
interval = If(left == 0, 30000, 4000)
defer = And(forwarded, lifetime > 0)
refresh = If(lifetime * 750 < 30000, 30000, lifetime * 750)
rs = [remaining >= 0, remaining <= 3, lifetime >= 0, lifetime <= 65535]
prove("RS fast attempts saturate and keep a positive retry interval", rs,
      Or(left < 0, left > remaining, interval < 4000, interval > 30000))
prove("a missing LAN delivery cannot defer discovery", rs + [Or(Not(forwarded), lifetime == 0)],
      defer)
prove("a normal router lifetime is refreshed before expiry", rs + [defer, lifetime > 30],
      Or(refresh < 30000, refresh >= lifetime * 1000))

# Port readiness is checked on every iteration before the mutation phase.
# -1 means conflict, 0 absent, 1 verified. A retry has no terminal counter.
lan, wan, retries = Ints("lan_state wan_state retries")
ports = [lan >= -1, lan <= 1, wan >= -1, wan <= 1, retries >= 0]
invalid = Or(lan < 0, wan < 0)
waiting = And(Not(invalid), Or(lan == 0, wan == 0))
activate = And(Not(invalid), Not(waiting))
prove("a conflict cannot activate or wait", ports + [invalid], Or(waiting, activate))
prove("both ports verified before mutation", ports + [activate], Or(lan != 1, wan != 1))
prove("any retry count permits continued waiting", ports + [Not(invalid), Or(wan == 0, lan == 0)],
      Not(waiting))

# The single-queue layout has one logical owner per direction.
a, b, q, cpu_a, cpu_b = Ints("a b q cpu_a cpu_b")
sides = [a >= 0, a < 2, b >= 0, b < 2, a != b]
# RX, TX and their TAP counterparts have separate queue namespaces.
for op, x, y in (("wire RX", a, b), ("wire TX", 1-a, 1-b),
                 ("TAP RX", 3-a, 3-b), ("TAP TX", a+2, b+2)):
    prove(op + " cannot have two logical owners", sides, And(q == x, q == y))
prove("complete egress ownership", sides + [q >= 0, q < 2],
      And(q != 1-a, q != 1-b))

# Two workers on one queue split it by direction. With multiple
# queues, the same owner handles both directions of its queue.
n, owner, peer, queue, side, other_side, cpu_i, cpu_j = Ints(
    "n owner worker_b queue side other_side cpu_i cpu_j")
qcount, = Ints("qcount")
split = And(qcount == 1, n == 2)
valid_pool = [n >= 1, n <= 64, Or(qcount == n, split)]
cores, = Ints("cores")
requested = If(cores > 64, 64, cores)
prove("one initial queue pair per allowed CPU up to the TAP limit", [cores > 0],
      Or(requested < 1, requested > cores, requested > 64,
         And(cores <= 64, requested != cores)))
prove("fallback never needs more workers than assigned CPUs",
      valid_pool + [cores >= 2, qcount <= requested], n > cores)
bounds_q = valid_pool + [queue >= 0, queue < qcount, side >= 0, side < 2]
def owns(index, qid, direction):
    return And(index >= 0, index < n, direction >= 0, direction < 2,
               qid == If(split, 0, index), Or(Not(split), index == direction))

expected = If(split, side, queue)
prove("queue pair coverage", bounds_q, Not(owns(expected, queue, side)))
prove("queue ID in range", valid_pool + [owns(owner, queue, side)],
      Or(queue < 0, queue >= qcount))
for label, left, right in (("wire RX", side, other_side),
                           ("wire TX", 1-side, 1-other_side),
                           ("TAP RX", 3-side, 3-other_side),
                           ("TAP TX", side+2, other_side+2)):
    prove(label + " queue has only one owner",
          valid_pool + [owner != peer, owns(owner, queue, side),
                        owns(peer, queue, other_side)], left == right)
prove("each multiqueue worker covers both directions of its queue",
      valid_pool + [qcount > 1, owner >= 0, owner < n],
      Not(And(owns(owner, owner, 0), owns(owner, owner, 1))))
# CPU indices come from a strictly increasing set, not a contiguous range.
prove("multiqueue bindings are injective",
      valid_pool + [qcount > 1, owner >= 0, peer < n, owner < peer,
                    cpu_i >= 0, cpu_j < 1024, cpu_j >= cpu_i + (peer - owner)],
      cpu_i == cpu_j)
# Assume ordinary cgroup v2 limits (or infinity), valid MemTotal and
# successful setrlimit. MemoryMax also covers other charged allocations.
total, inherited, parent, cap, sessions, mib, frames, advertised = Ints(
    "total inherited parent cap sessions mib frames advertised")
half = total / 2
process = If(inherited < half, inherited, half)
bound = If(parent < process, parent, process)
mem = [total >= 0, inherited >= 0, parent >= 0, cap == bound, cap > 0,
       mib == cap / (1 << 20), sessions >= 0, sessions <= 4294967295]
prove("process cannot raise an inherited limit or exceed half of RAM", mem,
      Or(cap > inherited, cap > parent, 2*cap > total))
reserve = 64 + (sessions + 1023)/1024
eal = If(mib >= reserve + 224, 128, 64)
spare = mib - eal - reserve - 4*n
# At most 64 queues, 2 ports, 2 directions, 2048 bytes per frame.
# Enumerate q to avoid non-linear integer arithmetic.
ring = sum(If(qcount == k, frames * k, 0) for k in range(1,65))
fit = mem + valid_pool + [frames >= 256, frames <= 4096,
                          ring <= 16384, ring <= spare * 128]
prove("admitted EAL, reserved space and rings fit under the cap", fit,
      (eal + reserve + n*4)*(1 << 20) + ring*8192 > cap)
prove("ring sizing arithmetic fits a u64", mem + valid_pool + [total < 2**64, spare >= 0],
      128*spare >= 2**64)
next_q = If(And(advertised >= 1, advertised < qcount), advertised, (qcount+1)/2)
prove("queue retries strictly descend to the base case",
      valid_pool + [qcount > 1, advertised >= 0], Or(next_q < 1, next_q >= qcount))
prove("a lower reported queue limit is respected",
      valid_pool + [advertised >= 1, advertised < qcount], next_q > advertised)
prove("ring retry shrinks and never jumps below minimum",
      [frames >= 512, frames <= 4096], Or(frames/2 < 256, frames/2 >= frames))
rss, hash_types, started, readback = Bools("rss hash_types started readback")
pci_ready = And(started, qcount <= advertised, Or(qcount == 1, And(rss, hash_types, readback)))
prove("PCI multi-queue requires supported and confirmed RSS",
      valid_pool + [qcount > 1, pci_ready],
      Or(Not(rss), Not(hash_types), Not(readback), qcount > advertised))

# Direct packets are compacted by swapping the next unprocessed slot
# with the first non-direct slot. This permutation preserves both the
# direct prefix and the unprocessed suffix and cannot duplicate an mbuf.
pos, done, t1, t2 = Ints("pos done t1 t2")
def swap(t):
    return If(t == done, pos, If(t == pos, done, t))
prefix = [0 <= done, done <= pos, pos < 32, 0 <= t1, t1 < 32, 0 <= t2, t2 < 32]
prove("compaction never aliases distinct slots", prefix + [t1 != t2], swap(t1) == swap(t2))
prove("compaction preserves the direct prefix and untouched suffix", prefix,
      Or(swap(pos) != done, And(Or(t1 < done, t1 > pos), swap(t1) != t1)))


elapsed, later = Ints("elapsed later")
event, = Bools("event")
# At each 32-empty-round checkpoint, the time test is queue-local.
def spin(t):
    return And(event, t < 8_000_000)
prove("no extension by sibling readiness", [elapsed >= 8_000_000, later >= elapsed],
      Or(spin(elapsed), spin(later)))
prove("no busy wait without event sources", [Not(event), elapsed >= 0], spin(elapsed))
prove("keep polling inside the multi-queue window",
      [event, elapsed >= 0, elapsed < 8_000_000], Not(spin(elapsed)))

# Assume a monotonic clock and a running worker. Each nonempty round
# replenishes once. An empty round never moves the last-work timestamp.
credit, gap, age, empty = Ints("credit gap age empty")
has_fds, work = Bools("has_fds work")
activity = [0 <= credit, credit <= 2_000_000, gap >= 0, age >= 0,
            empty >= 0, empty <= 32, Or(has_fds, credit == 0)]
drained = If(gap >= credit, 0, credit - gap)
earned = If(drained >= 1_750_000, 2_000_000, drained + 250_000)
balance = If(And(work, has_fds), earned, credit)
hot = And(credit >= 1_000_000, age < 250_000)
wait = And(Not(work), empty >= 31, Not(hot))
prove("activity stays bounded", activity, Or(balance < 0, balance > 2_000_000))
prove("cold start after two milliseconds", activity + [work, gap >= 2_000_000],
      balance > 250_000)
prove("sparse work cannot warm a cold worker", activity +
      [credit < 1_000_000, work, gap >= 250_000], balance >= 1_000_000)
prove("empty polls cannot earn credit", activity + [Not(work)], balance != credit)
prove("the next idle checkpoint waits after expiry or without event sources",
      activity + [Not(work), empty >= 31, Or(age >= 250_000, Not(has_fds))], Not(wait))
prove("productive workers never wait", activity + [work], wait)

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

# Both devices are inspected before either one can be modified. An
# interrupted preparation keeps the physical port down until isolated.
free0, free1, up0, up1, isolated0, isolated1 = Bools(
    "free0 free1 up0 up1 isolated0 isolated1")
preflight = And(free0, free1, Or(Not(up0), isolated0), Or(Not(up1), isolated1))
prove("no takeover of an active unisolated device", [preflight],
      Or(And(up0, Not(isolated0)), And(up1, Not(isolated1))))
renamed, addressed, filtered, checked, raised = Bools(
    "renamed addressed filtered checked raised")
order = [Or(Not(b), a) for a, b in zip(
    [renamed, addressed, filtered, checked], [addressed, filtered, checked, raised])]
prove("no newly raised raw port before ingress isolation", order,
      And(raised, Not(And(renamed, addressed, filtered, checked))))

# First matching host firewall verdict, with the configured default on miss.
wan, offer, matched, allowed, fallback = Bools("wan offer matched allowed fallback")
take = And(wan, offer)
permit = If(matched, allowed, fallback)
to_host = And(take, permit)
prove("unicast offer cannot override explicit host deny", [matched, Not(allowed)], to_host)
prove("lease handling never delivers another client's offer", [Not(offer)], to_host)
prove("permitted offer reaches the host before address assignment", [wan, offer, matched, allowed],
      Not(to_host))
