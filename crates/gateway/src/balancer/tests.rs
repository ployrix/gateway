use super::*;
use std::net::SocketAddr;

const CLIENT: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

fn endpoints(n: usize) -> Vec<Endpoint> {
    (0..n)
        .map(|i| Endpoint {
            address: EndpointAddr::Tcp(SocketAddr::from((
                [10, 0, 0, u8::try_from(i + 1).expect("small")],
                80,
            ))),
            name: None,
            health: Arc::new(TargetHealth::new(true)),
        })
        .collect()
}

fn balancer(weights: &[u32]) -> Balancer {
    Balancer::new(
        endpoints(weights.len()),
        weights,
        Balancing::RoundRobin,
        None,
    )
}

fn index(b: &Balancer, a: &EndpointAddr) -> usize {
    b.endpoints()
        .iter()
        .position(|x| x.address == *a)
        .expect("known")
}

fn counts(b: &Balancer, rounds: usize) -> Vec<usize> {
    let mut c = vec![0; b.endpoints().len()];
    for _ in 0..rounds {
        let a = b.pick(CLIENT, &Tried::default()).expect("healthy");
        c[index(b, &a.address)] += 1;
    }
    c
}

#[test]
fn weights_are_respected_and_interleaved() {
    assert_eq!(smooth_schedule(&[5, 1, 1]), vec![0, 0, 1, 0, 2, 0, 0]);
    let b = balancer(&[3, 1]);
    assert_eq!(counts(&b, 400), vec![300, 100]);
}

#[test]
fn equal_weights_are_plain_round_robin() {
    let b = balancer(&[7, 7, 7]);
    assert_eq!(b.schedule, vec![0, 1, 2]);
    assert_eq!(counts(&b, 300), vec![100, 100, 100]);
}

#[test]
fn unhealthy_and_excluded_targets_are_skipped() {
    let b = balancer(&[1, 1, 1]);
    b.endpoints()[1].health.set(false);
    let c = counts(&b, 100);
    assert_eq!(c[1], 0);
    let mut been = Tried::default();
    been.push(&b.pick_kept(0, &been).expect("there"));
    for _ in 0..10 {
        assert_eq!(
            b.pick(CLIENT, &been).expect("one left").address,
            b.endpoints()[2].address.clone()
        );
    }
    b.endpoints()[0].health.set(false);
    b.endpoints()[2].health.set(false);
    assert!(b.pick(CLIENT, &Tried::default()).is_none());
}

#[test]
fn least_connections_prefers_idle_targets_by_weight() {
    let b = Balancer::new(endpoints(3), &[1, 1, 2], Balancing::LeastConnections, None);
    // Held attempts keep their targets busy.
    let held: Vec<Attempt> = (0..4)
        .map(|_| b.pick(CLIENT, &Tried::default()).expect("pick"))
        .collect();
    let busy: Vec<u32> = (0..3)
        .map(|i| b.endpoints()[i].health.in_flight())
        .collect();
    assert_eq!(busy, vec![1, 1, 2], "load follows the weights");
    drop(held);
    assert!(b.endpoints().iter().all(|e| e.health.in_flight() == 0));
    // An idle target wins over busy ones.
    let a = b.pick(CLIENT, &Tried::default()).expect("pick");
    let c = b.pick(CLIENT, &Tried::default()).expect("pick");
    assert_ne!(a.address, c.address);
}

#[test]
fn consistent_hash_is_sticky_and_moves_few_clients() {
    let b = Balancer::new(endpoints(4), &[1, 1, 1, 1], Balancing::ConsistentHash, None);
    let clients: Vec<IpAddr> = (0..2000u32)
        .map(|i| IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i)))
        .collect();
    let first: Vec<EndpointAddr> = clients
        .iter()
        .map(|c| b.pick(*c, &Tried::default()).expect("pick").address.clone())
        .collect();
    let again: Vec<EndpointAddr> = clients
        .iter()
        .map(|c| b.pick(*c, &Tried::default()).expect("pick").address.clone())
        .collect();
    assert_eq!(first, again, "sticky");
    let mut share = [0usize; 4];
    for a in &first {
        share[index(&b, a)] += 1;
    }
    assert!(share.iter().all(|&s| (350..650).contains(&s)), "{share:?}");
    // Target 3 goes away: only its clients move.
    b.endpoints()[3].health.set(false);
    let after: Vec<EndpointAddr> = clients
        .iter()
        .map(|c| b.pick(*c, &Tried::default()).expect("pick").address.clone())
        .collect();
    let gone = b.endpoints()[3].address.clone();
    for (x, y) in first.iter().zip(&after) {
        if *x != gone {
            assert_eq!(x, y, "a client of a remaining target moved");
        }
    }
}

#[test]
fn the_breaker_ejects_then_lets_one_trial_through() {
    let passive = PassiveHealth {
        max_failures: 2,
        ejection_seconds: 1,
    };
    let b = Balancer::new(endpoints(2), &[1, 1], Balancing::RoundRobin, Some(passive));
    let bad = b.endpoints()[0].address.clone();
    let mut fails = 0;
    while fails < 2 {
        let mut a = b.pick(CLIENT, &Tried::default()).expect("pick");
        let ok = a.address != bad;
        a.report(ok);
        fails += usize::from(!ok);
    }
    assert!(b.endpoints()[0].health.is_ejected());
    for _ in 0..20 {
        assert_ne!(
            b.pick(CLIENT, &Tried::default()).expect("pick").address,
            bad
        );
    }
    // After the ejection: exactly one trial at a time.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let mut trial = None;
    for _ in 0..4 {
        let a = b.pick(CLIENT, &Tried::default()).expect("pick");
        if a.address == bad {
            assert!(trial.is_none(), "a second trial");
            trial = Some(a);
        }
    }
    let mut trial = trial.expect("a trial");
    // The trial fails: ejected again, for twice as long.
    trial.report(false);
    drop(trial);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    for _ in 0..10 {
        assert_ne!(
            b.pick(CLIENT, &Tried::default()).expect("pick").address,
            bad,
            "2 s now"
        );
    }
    std::thread::sleep(std::time::Duration::from_millis(1000));
    let mut closed = false;
    for _ in 0..4 {
        let mut a = b.pick(CLIENT, &Tried::default()).expect("pick");
        if a.address == bad {
            a.report(true);
            closed = true;
            break;
        }
    }
    assert!(closed && !b.endpoints()[0].health.is_ejected());
}

#[test]
fn an_abandoned_trial_frees_the_slot() {
    let passive = PassiveHealth {
        max_failures: 1,
        ejection_seconds: 1,
    };
    let b = Balancer::new(endpoints(1), &[1], Balancing::RoundRobin, Some(passive));
    b.pick(CLIENT, &Tried::default())
        .expect("pick")
        .report(false);
    assert!(b.pick(CLIENT, &Tried::default()).is_none(), "ejected");
    std::thread::sleep(std::time::Duration::from_millis(1100));
    drop(b.pick(CLIENT, &Tried::default()).expect("trial"));
    assert!(
        b.pick(CLIENT, &Tried::default()).is_some(),
        "the slot is free again"
    );
}

/// What a simulated target does with a request.
#[derive(Clone, Copy)]
enum Does {
    /// Answers with this status after about this many milliseconds.
    Answers(u16, u64),
    /// Has no open port.
    Refuses,
    /// Answers after the first time, or in one of ten cases the second.
    Mixed(u64, u64),
}

/// How many requests a simulated target works on at once; the others wait.
const WORKERS: usize = 16;

#[derive(Default)]
struct Seen {
    /// Per target: requests it got.
    got: Vec<usize>,
    /// Milliseconds until each visitor had an answer.
    times: Vec<u64>,
    /// Visitors who got an error.
    errors: usize,
}

impl Seen {
    fn share(&self, i: usize) -> f64 {
        self.got[i] as f64 / self.got.iter().sum::<usize>() as f64
    }

    fn mean(&self) -> f64 {
        self.times.iter().sum::<u64>() as f64 / self.times.len() as f64
    }

    fn percentile(&mut self, p: f64) -> u64 {
        self.times.sort_unstable();
        self.times[((self.times.len() - 1) as f64 * p) as usize]
    }
}

/// Visitors and targets on a clock of their own, so that a minute of
/// traffic takes no time and always goes the same way.
struct Sim {
    b: Balancer,
    now: u64,
    seed: u64,
    /// Per target: when each of its workers is free.
    free: Vec<Vec<u64>>,
    /// Attempts under way: when they end, what with, when they were picked.
    open: Vec<(u64, u16, u64, Attempt)>,
}

impl Sim {
    fn new(n: usize, balancing: Balancing) -> Self {
        Self::weighted(&vec![1; n], balancing)
    }

    fn weighted(weights: &[u32], balancing: Balancing) -> Self {
        let n = weights.len();
        Self {
            b: Balancer::new(endpoints(n), weights, balancing, None),
            now: 1_000,
            seed: 7,
            free: vec![vec![0; WORKERS]; n],
            open: Vec::new(),
        }
    }

    /// Every target works on one request at a time.
    fn one_at_a_time(mut self) -> Self {
        self.free.iter_mut().for_each(|w| w.truncate(1));
        self
    }

    fn random(&mut self) -> f64 {
        self.seed = self.seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        (mix(self.seed) >> 11) as f64 / (1u64 << 53) as f64
    }

    /// `per_second` visitors for `seconds`, evenly spread.
    fn run(&mut self, per_second: u64, seconds: u64, does: &[Does]) -> Seen {
        let mut seen = Seen {
            got: vec![0; does.len()],
            ..Seen::default()
        };
        let end = self.now + seconds * 1_000;
        let mut due = 0;
        while self.now < end {
            self.finish(&mut seen);
            due += per_second;
            while due >= 1_000 {
                due -= 1_000;
                self.visitor(does, &mut seen);
            }
            self.now += 1;
        }
        seen
    }

    fn finish(&mut self, seen: &mut Seen) {
        let now = self.now;
        let mut i = 0;
        while i < self.open.len() {
            if self.open[i].0 > now {
                i += 1;
                continue;
            }
            let (_, code, began, mut a) = self.open.swap_remove(i);
            let code = http::StatusCode::from_u16(code).expect("status");
            a.answered_at(code, Some(now - began), now);
            a.report_at(true, now);
            seen.times.push(now - began);
            seen.errors += usize::from(code.is_server_error());
        }
    }

    /// One visitor, as `proxy::forward` serves it: another target when one
    /// refuses the connection.
    fn visitor(&mut self, does: &[Does], seen: &mut Seen) {
        let mut been = Tried::default();
        for _ in 0..Tried::MOST {
            let Some(mut a) = self.b.pick_at(CLIENT.into(), &been, self.now) else {
                break;
            };
            let i = a.index();
            seen.got[i] += 1;
            let does = match does[i] {
                Does::Mixed(_, long) if self.random() < 0.1 => Does::Answers(200, long),
                Does::Mixed(short, _) => Does::Answers(200, short),
                other => other,
            };
            match does {
                Does::Mixed(..) => unreachable!("chosen above"),
                Does::Refuses => {
                    a.report_at(false, self.now);
                    been.push(&a);
                }
                Does::Answers(code, ms) => {
                    // From half of the time to one and a half times it.
                    let ms = (ms as f64 * (0.5 + self.random())) as u64;
                    let worker = self.free[i].iter_mut().min().expect("workers");
                    let begins = (*worker).max(self.now);
                    *worker = begins + ms;
                    self.open.push((begins + ms, code, self.now, a));
                    return;
                }
            }
        }
        seen.errors += 1;
    }
}

const FINE: Does = Does::Answers(200, 20);

/// The same traffic with targets that only take turns, and as it is.
fn both(per_second: u64, seconds: u64, does: &[Does]) -> (Seen, Seen) {
    let run = |b| Sim::new(does.len(), b).run(per_second, seconds, does);
    (run(Balancing::StrictRoundRobin), run(Balancing::RoundRobin))
}

#[test]
fn equal_targets_get_equal_shares_and_lose_nothing() {
    for (n, rate) in [(2, 20), (2, 900), (4, 50), (4, 2_500), (7, 3_000)] {
        let (strict, now) = both(rate, 60, &vec![FINE; n]);
        for i in 0..n {
            let part = now.share(i) * n as f64;
            assert!(
                (0.95..1.05).contains(&part),
                "{n} at {rate}/s: {:?}",
                now.got
            );
        }
        assert!(
            now.mean() <= strict.mean() * 1.02,
            "{n} at {rate}/s: {} ms, was {}",
            now.mean(),
            strict.mean()
        );
        assert_eq!(now.errors, 0);
    }
}

/// Applications whose pages take very different times, on equal targets:
/// chance must not look like a slow target.
#[test]
fn pages_of_different_cost_do_not_unbalance_equal_targets() {
    for (rate, does) in [
        (40, Does::Mixed(20, 2_000)),
        (100, Does::Mixed(10, 1_000)),
        (5, Does::Mixed(50, 5_000)),
    ] {
        let (mut strict, mut now) = both(rate, 300, &[does; 3]);
        // (With few requests chance decides more.)
        for i in 0..3 {
            let part = now.share(i) * 3.0;
            assert!((0.85..1.15).contains(&part), "at {rate}/s: {:?}", now.got);
        }
        assert!(now.mean() <= strict.mean() * 1.05, "at {rate}/s");
        let (is, was) = (now.percentile(0.99), strict.percentile(0.99));
        assert!(
            is <= was + was / 10,
            "at {rate}/s 99 % within {is}, was {was}"
        );
    }
    // Where a long page keeps the others waiting, they go elsewhere.
    let run = |b| {
        let mut sim = Sim::new(3, b).one_at_a_time();
        sim.run(12, 600, &[Does::Mixed(20, 1_000); 3])
    };
    let (strict, now) = (run(Balancing::StrictRoundRobin), run(Balancing::RoundRobin));
    assert!(
        now.mean() * 1.3 < strict.mean(),
        "{} ms, was {}",
        now.mean(),
        strict.mean()
    );
}

#[test]
fn a_slow_target_gets_little_until_it_is_well_again() {
    let slow = Does::Answers(200, 400);
    let (mut strict, mut now) = both(300, 60, &[FINE, slow, FINE]);
    assert!(now.share(1) < 0.03, "{:?}", now.got);
    assert!(now.got[1] > 5, "it is asked now and then: {:?}", now.got);
    let (was, is) = (strict.percentile(0.95), now.percentile(0.95));
    assert!(is * 10 < was, "95 % within {is} ms, was {was}");

    // It is well again: seen by itself, and soon.
    let mut sim = Sim::new(3, Balancing::RoundRobin);
    sim.run(300, 30, &[FINE, slow, FINE]);
    sim.run(300, 30, &[FINE; 3]);
    let after = sim.run(300, 30, &[FINE; 3]);
    assert!((0.30..0.36).contains(&after.share(1)), "{:?}", after.got);
}

/// The first page after a start takes long, whatever the target is like: it
/// keeps its turns.
#[test]
fn a_slow_first_answer_says_little() {
    for first in [60, 300, 2_000] {
        for (n, rate) in [(2, 20), (2, 900), (3, 300)] {
            let mut sim = Sim::new(n, Balancing::RoundRobin);
            for (i, e) in sim.b.endpoints().iter().enumerate() {
                let ms = if i == 1 { first } else { 20 };
                e.health.answered_in(Some(ms), sim.now);
            }
            let part = sim.run(rate, 2, &vec![FINE; n]).share(1) * n as f64;
            assert!(part > 0.9, "{first} ms, {n} at {rate}/s: {part}");
        }
    }
}

#[test]
fn a_target_that_fails_quickly_does_not_draw_the_traffic() {
    for quick in [Does::Answers(500, 1), Does::Answers(503, 0)] {
        let (strict, now) = both(300, 60, &[FINE, quick, FINE]);
        assert!(strict.share(1) > 0.32);
        assert!(now.share(1) < 0.04, "{:?}", now.got);
        assert!(now.errors * 8 < strict.errors);
        // Also beside applications that take their time.
        let long = Does::Answers(200, 3_000);
        let now = Sim::new(3, Balancing::RoundRobin).run(4, 300, &[long, quick, long]);
        assert!(now.share(1) < 0.05, "{:?}", now.got);
    }
    // One that answers 404 at once may be broken too: it gets no more than
    // its turns.
    let (_, now) = both(300, 60, &[FINE, Does::Answers(404, 1), FINE]);
    assert!((0.30..0.40).contains(&now.share(1)), "{:?}", now.got);
}

#[test]
fn nobody_notices_a_dead_target() {
    let (strict, now) = both(300, 120, &[FINE, Does::Refuses, FINE]);
    // Both move on, and the breaker is on without being asked for.
    assert_eq!((strict.errors, now.errors), (0, 0));
    assert!(strict.got[1] < 20 && now.got[1] < 20, "{:?}", now.got);
    // All but one of four.
    let dead = Does::Refuses;
    let (_, now) = both(300, 120, &[dead, dead, FINE, dead]);
    assert_eq!(now.errors, 0, "{:?}", now.got);
}

#[test]
fn the_own_breaker_never_takes_the_last_target() {
    for balancing in [
        Balancing::RoundRobin,
        Balancing::StrictRoundRobin,
        Balancing::LeastConnections,
        Balancing::ConsistentHash,
    ] {
        let mut sim = Sim::new(2, balancing);
        let down = sim.run(50, 300, &[Does::Refuses; 2]);
        assert_eq!(down.errors, 15_000);
        // The first request after an outage is served, however long that was.
        let up = sim.run(50, 1, &[FINE; 2]);
        assert_eq!(up.errors, 0, "{balancing:?}");
        // And the other target comes back within its longest ejection.
        sim.run(50, 150, &[FINE; 2]);
        if balancing != Balancing::ConsistentHash {
            let after = sim.run(50, 30, &[FINE; 2]);
            assert!(
                (0.45..0.55).contains(&after.share(0)),
                "{balancing:?} {:?}",
                after.got
            );
        }
        // A breaker that was asked for does what it says.
        let written = Balancer::new(
            endpoints(2),
            &[1, 1],
            balancing,
            Some(PassiveHealth::default()),
        );
        for e in written.endpoints() {
            for _ in 0..5 {
                e.health.passive_result(
                    false,
                    Kind::Normal,
                    &PassiveHealth::default(),
                    MAX_EJECTION_MS,
                    1_000,
                );
            }
        }
        assert!(
            written
                .pick_at(CLIENT.into(), &Tried::default(), 1_001)
                .is_none()
        );
        assert!(!written.any_available(&Tried::default()));
    }
}

#[test]
fn a_new_target_starts_slowly() {
    for balancing in [
        Balancing::RoundRobin,
        Balancing::StrictRoundRobin,
        Balancing::LeastConnections,
    ] {
        let mut sim = Sim::new(3, balancing);
        sim.run(600, 5, &[FINE; 3]);
        sim.b.endpoints()[2].health.start_slowly(sim.now);
        let shares: Vec<f64> = (0..5)
            .map(|_| sim.run(600, 8, &[FINE; 3]).share(2))
            .collect();
        assert!(shares[0] < 0.15, "{balancing:?} {shares:?}");
        assert!(
            shares.windows(2).take(3).all(|w| w[0] < w[1]),
            "{balancing:?} {shares:?}"
        );
        assert!(
            (0.31..0.36).contains(&shares[4]),
            "{balancing:?} {shares:?}"
        );

        // All new together: nothing to be careful about.
        let mut sim = Sim::new(3, balancing);
        for e in sim.b.endpoints() {
            e.health.start_slowly(sim.now);
        }
        let first = sim.run(600, 5, &[FINE; 3]);
        assert!(
            (0.31..0.36).contains(&first.share(2)),
            "{balancing:?} {:?}",
            first.got
        );

        // The only one left gets everything, new or not.
        let mut sim = Sim::new(2, balancing);
        sim.b.endpoints()[1].health.start_slowly(sim.now);
        sim.b.endpoints()[0].health.set(false);
        assert_eq!(sim.run(100, 5, &[FINE; 2]).got, [0, 500]);
    }
}

#[test]
fn different_weights_are_the_operators_word() {
    // A canary keeps its 5 %, although it is slower.
    let mut sim = Sim::weighted(&[95, 5], Balancing::RoundRobin);
    let seen = sim.run(200, 60, &[FINE, Does::Answers(200, 200)]);
    assert!((0.049..0.051).contains(&seen.share(1)), "{:?}", seen.got);
}

#[test]
fn a_client_that_gives_up_says_something_about_the_target() {
    let h = TargetHealth::new(true);
    let ms = |now| h.recent(now).and_then(Recent::ms);
    let near = |a: Option<f32>, b: f32| (a.expect("known") / b - 1.0).abs() < 0.01;
    h.no_answer_for(20, 5_000);
    assert_eq!(ms(5_000), None, "too short to say anything");
    // The first one does not count here either.
    h.no_answer_for(9_000, 5_000);
    h.no_answer_for(4_000, 5_100);
    assert!(near(ms(5_100), 4_000.0));
    // Who has less patience says nothing against that, but he waited too.
    h.no_answer_for(1_000, 5_200);
    let speed = h.recent(5_200).and_then(Recent::speed);
    assert!(near(speed, 4_000.0), "{speed:?}");
    h.no_answer_for(1_000, 6_000);
    assert!(near(ms(6_000), 4_000.0));
    let faded = h.faded(5_200 + 5_000).and_then(Recent::ms);
    assert!(near(faded, 4_000.0 / std::f32::consts::E), "{faded:?}");
    assert_eq!(ms(5_200 + 31_000), None, "too long ago");
}

/// One of two targets never answers, and the only client there is always
/// waits equally long: nearly all it asks for goes to the other one.
#[test]
fn a_target_that_hangs_is_found_out_by_one_patient_client() {
    for patience in [1_000, 5_000, 10_000] {
        let b = balancer(&[1, 1]);
        let (mut now, mut hung, mut all) = (1_000, 0, 0);
        while now < 600_000 {
            let mut a = b
                .pick_at(CLIENT.into(), &Tried::default(), now)
                .expect("one");
            all += 1;
            if a.index() == 1 {
                hung += 1;
                now += patience;
                a.over(|| now);
                std::mem::forget(a);
            } else {
                now += 20;
                a.answered_at(http::StatusCode::OK, Some(20), now);
                a.report_at(true, now);
            }
            now += 200;
        }
        assert!(hung * 20 < all, "{patience} ms: {hung} of {all}");
    }
}

/// The second and the third time weigh half each at least, however soon
/// they come after the one before.
#[test]
fn early_times_weigh_more() {
    let h = TargetHealth::new(true);
    h.answered_in(Some(10), 1);
    h.answered_in(Some(1_000), 33);
    h.answered_in(Some(10), 49);
    let speed = h.recent(49).and_then(Recent::speed).expect("known");
    assert!((99.0..101.0).contains(&speed), "{speed}");
}

/// Pages that are not there say nothing about a target that was slow: it is
/// asked again as soon as without them.
#[test]
fn requests_for_missing_pages_keep_no_target_out() {
    let h = TargetHealth::new(true);
    for i in 0..3 {
        h.answered_in(Some(5_000), 1_000 + i * 16);
    }
    for i in 0..700 {
        h.answered_in(None, 1_100 + i * 16);
    }
    let ms = h.faded(12_000).and_then(Recent::ms).expect("known");
    assert!(ms < 5_000.0 / 7.0, "{ms}");
    assert_eq!(h.recent(1_032 + 30_000), None, "nor for longer");
    // They do say that it does not fail any more.
    for i in 0..200 {
        h.failed(40_000 + i * 16);
    }
    let failing = h.recent(43_200).expect("known").trouble();
    for i in 0..700 {
        h.answered_in(None, 43_200 + i * 16);
    }
    let after = h.recent(54_400).expect("known").trouble();
    assert!(failing > 1_000.0 && after < 2.0, "{failing} {after}");
}

/// What is known of a target is void after a quiet day, also after two: the
/// clock's steps come round in three.
#[test]
fn nothing_is_known_after_quiet_days() {
    const HOUR: u64 = 3_600_000;
    for hours in [1, 24, 36, 38, 48, 72, 74] {
        let h = TargetHealth::new(true);
        for i in 0..200 {
            h.failed(HOUR + i * 16);
        }
        // (Another thread read its clock a little earlier.)
        assert!(h.recent(HOUR).is_some());
        let later = HOUR + hours * HOUR;
        assert_eq!(h.recent(later), None, "{hours} h");
        h.answered_in(Some(20), later);
        let now = h.recent(later).expect("known");
        assert_eq!((now.ms(), now.trouble()), (Some(20.0), 1.0), "{hours} h");
    }
}

/// A target that its breaker keeps out until 2,000.
fn ejected_until_2000(cfg: &PassiveHealth) -> TargetHealth {
    let h = TargetHealth::new(true);
    for _ in 0..cfg.max_failures {
        h.passive_result(false, Kind::Normal, cfg, MAX_EJECTION_MS, 1_000);
    }
    assert!(h.is_ejected());
    h
}

/// The one request let through after an ejection keeps others back for a
/// second, the next one for two, and so on, while nobody knows how they
/// end. And what one of them says later does not undo what another found
/// out.
#[test]
fn trials_go_out_ever_more_seldom() {
    let cfg = PassiveHealth {
        max_failures: 2,
        ejection_seconds: 1,
    };
    let h = ejected_until_2000(&cfg);
    let says = |ok, kind, now| h.passive_result(ok, kind, &cfg, MAX_EJECTION_MS, now);
    let trial = |at: u64| {
        let may = h.may_admit(at, false);
        let is = h.admit(at, false) == Admission::Trial(at as u32);
        assert_eq!(may, is, "{at}");
        is
    };
    assert!(!trial(1_999));
    for (from, to) in [(2_000, 3_000), (3_000, 5_000), (5_000, 9_000)] {
        assert!(trial(from), "{from}");
        assert!(!trial(from), "one of two at once");
        assert!(!trial(to - 1), "{to}");
    }
    assert!(trial(9_000));
    // One of them fails: out for two seconds, whatever another says.
    says(false, Kind::Trial, 9_100);
    says(true, Kind::Trial, 9_200);
    assert!(h.is_ejected());
    says(false, Kind::Trial, 9_300);
    assert!(!trial(11_099));
    assert!(trial(11_100));
    assert!(!trial(12_099));
    assert!(trial(12_100), "it begins with a second again");
    // Now it succeeds. The other's failure counts like any one failure.
    says(true, Kind::Trial, 12_200);
    says(false, Kind::Trial, 12_300);
    assert_eq!(h.admit(12_300, false), Admission::Yes);
    says(false, Kind::Normal, 12_400);
    assert_eq!(h.admit(12_400, false), Admission::No);

    // One that is given up frees the place, as if it had not been sent.
    assert!(trial(13_400));
    h.release_trial(13_400);
    assert!(trial(13_401));
    assert!(trial(14_401), "after one second, not two");
    // But not the place of a later one.
    h.release_trial(13_401);
    assert!(!trial(14_500));
    h.release_trial(14_401);
    assert!(trial(14_501));
    assert!(!trial(16_500), "two were out before");
    assert!(trial(16_501));
}

/// Of requests that may stay open for as long as their client likes, one a
/// second is let through where no other came, and keeps nobody else back:
/// not until the target has everything of it.
#[test]
fn an_open_ended_trial_keeps_only_its_like_back() {
    let cfg = PassiveHealth {
        max_failures: 1,
        ejection_seconds: 1,
    };
    let trial = |h: &TargetHealth, at: u64, open: bool| {
        let may = h.may_admit(at, open);
        let is = h.admit(at, open) == Admission::Trial(at as u32);
        assert_eq!(may, is, "{at}");
        is
    };
    let h = ejected_until_2000(&cfg);
    assert!(!trial(&h, 2_999, true), "others first");
    assert!(trial(&h, 3_000, true));
    assert!(!trial(&h, 3_500, true), "one a second");
    assert!(trial(&h, 3_500, false), "nobody else waits for it");
    assert!(!trial(&h, 4_499, true), "but it waits for others");
    assert!(trial(&h, 4_500, true));
    h.release_trial(4_500);
    assert!(trial(&h, 4_501, true), "given up");
    // Its success is as good as any.
    h.passive_result(true, Kind::Trial, &cfg, MAX_EJECTION_MS, 4_600);
    assert_eq!(h.admit(4_600, true), Admission::Yes);

    // The target has all of it and does not answer.
    let h = ejected_until_2000(&cfg);
    assert!(trial(&h, 3_000, true));
    h.has_all_of_trial(3_000, 3_010);
    assert!(!trial(&h, 3_999, false), "now others wait for it");
    assert!(trial(&h, 4_000, true));
    h.has_all_of_trial(4_000, 4_010);
    assert!(!trial(&h, 5_999, false), "and longer for the second");
    assert!(!trial(&h, 5_999, true));
    // Its client leaves.
    h.release_trial(4_000);
    assert!(trial(&h, 5_999, false));
    // What is said after the breaker closed does nothing.
    h.passive_result(true, Kind::Trial, &cfg, MAX_EJECTION_MS, 6_000);
    h.has_all_of_trial(5_999, 6_001);
    assert_eq!(h.admit(6_001, false), Admission::Yes);
}

/// The same by way of the balancer, for a request with a body.
#[test]
fn a_request_with_a_body_is_a_trial_only_for_want_of_others() {
    let cfg = PassiveHealth {
        max_failures: 1,
        ejection_seconds: 1,
    };
    let b = Balancer::new(endpoints(1), &[1], Balancing::RoundRobin, Some(cfg));
    let (with_body, without) = (Tried::of(false), Tried::of(true));
    let pick = |at: u64, tried: &Tried| b.pick_at(CLIENT.into(), tried, at);
    let mut first = pick(1_000, &without).expect("closed");
    first.report_at(false, 1_000);
    assert!(pick(2_500, &with_body).is_none());
    let slow = pick(3_100, &with_body).expect("a trial");
    let (health, began) = slow.trial_with_body().expect("with a body");
    assert_eq!(began, 3_100);
    let mut quick = pick(3_200, &without).expect("not kept back by it");
    assert!(quick.is_trial() && quick.trial_with_body().is_none());
    quick.report_at(true, 3_300);
    assert!(!health.is_ejected(), "back");
    drop(slow);
    let usual = pick(3_400, &with_body).expect("closed");
    assert!(usual.trial_with_body().is_none());
}

#[test]
fn a_popular_key_does_not_drown_its_target() {
    let b = Balancer::new(endpoints(4), &[1; 4], Balancing::ConsistentHash, None);
    let mut held = Vec::new();
    let pick = || b.pick(CLIENT, &Tried::default()).expect("pick");
    let own = pick().index();
    for _ in 0..HASH_LOAD_FROM {
        held.push(pick());
    }
    assert!(
        held.iter().all(|a| a.index() == own),
        "below the limit a client stays"
    );
    for _ in 0..1_000 {
        held.push(pick());
    }
    let open: Vec<u32> = b.endpoints().iter().map(|e| e.health.in_flight()).collect();
    let most = open.iter().max().expect("targets");
    assert!(*most <= 1_064 * 3 / 8 + 1, "{open:?}");
    held.clear();
    assert_eq!(pick().index(), own, "back when there is room");
}

/// The four numbers survive being one word, and what is measured moves
/// them as it should.
#[test]
fn what_is_known_of_a_target_fits_in_a_word() {
    let h = TargetHealth::new(true);
    let at = |t: u64| h.recent(t).expect("known");
    // The first time is forgotten, and two more say how quick it is.
    h.answered_in(Some(900), 1);
    assert_eq!((at(1).ms(), at(1).speed()), (Some(900.0), None));
    assert_eq!(at(1).trouble(), 1.0);
    h.answered_in(Some(0), 33);
    h.answered_in(None, 49);
    assert_eq!((at(49).ms(), at(49).speed()), (Some(1.0), None));
    h.answered_in(Some(0), 65);
    assert_eq!(at(65).speed(), Some(1.0));
    // Everything takes 80 ms now: half way in about 3.5 s, on the scale
    // where twice as long is one step.
    let mut t = 65;
    while t < 3_530 {
        t += 16;
        h.answered_in(Some(80), t);
    }
    let ms = at(t).ms().expect("measured");
    assert!((8.0..10.0).contains(&ms), "{ms}");
    while t < 60_000 {
        t += 16;
        h.answered_in(Some(80), t);
    }
    let ms = at(t).ms().expect("measured");
    assert!((79.0..81.0).contains(&ms), "{ms}");
    // One long page in ten is not twice as slow.
    for i in 0..3_000 {
        t += 16;
        h.answered_in(Some(if i % 10 == 0 { 8_000 } else { 80 }), t);
    }
    let ms = at(t).ms().expect("measured");
    assert!((110.0..160.0).contains(&ms), "{ms}");
    // Failures are seen within a fifth of a second, and are over some
    // seconds after the last one. The time is not touched by them.
    for _ in 0..13 {
        t += 16;
        h.failed(t);
    }
    assert!(at(t).trouble() > 2.0, "{:?}", at(t));
    assert_eq!(at(t).ms(), Some(ms));
    for _ in 0..1_000 {
        t += 16;
        h.failed(t);
    }
    assert!(at(t).trouble() > 100_000.0, "{:?}", at(t));
    for _ in 0..700 {
        t += 16;
        h.answered_in(None, t);
    }
    assert!(at(t).trouble() < 2.0, "{:?}", at(t));
    // The clock's steps come round after three days.
    let h = TargetHealth::new(true);
    let end = u64::from(Recent::STEPS) << 4;
    h.answered_in(Some(50), end - 100);
    h.answered_in(Some(50), end + 100);
    let r = h.recent(end + 200).and_then(Recent::ms).expect("known");
    assert!((49.9..50.1).contains(&r), "{r}");
}

/// Right after a start, when all targets are new, one that fails is passed
/// over like at any other time.
#[test]
fn new_targets_are_compared_too() {
    let mut sim = Sim::new(3, Balancing::RoundRobin);
    for e in sim.b.endpoints() {
        e.health.start_slowly(sim.now);
    }
    let seen = sim.run(300, 20, &[FINE, Does::Answers(500, 1), FINE]);
    assert!(seen.share(1) < 0.04, "{:?}", seen.got);
}

/// What `hash_by` names decides, and only that; without it the client does.
#[test]
fn a_named_key_decides_the_target() {
    let request = |uri: &str, headers: &[(&'static str, &'static str)]| {
        let mut h = http::HeaderMap::new();
        for (n, v) in headers {
            h.append(*n, http::HeaderValue::from_static(v));
        }
        (uri.parse::<http::Uri>().expect("uri"), h)
    };
    let hash = |by: &HashBy, (uri, h): &(http::Uri, http::HeaderMap)| named_key(by, h, uri);
    let one = request(
        "http://h.test/a/b?x=1&id=7%2F&id=8",
        &[
            ("x-user", "ada"),
            ("cookie", "a=1; sid=s1"),
            ("cookie", "b=2"),
        ],
    );
    let name = |n: &str| n.to_owned();
    // The same in everything named, different in the rest.
    for (by, same, other) in [
        (
            HashBy::Path,
            request("/a/b?y", &[]),
            request("/a/c?x=1", &[]),
        ),
        (
            HashBy::Uri,
            request("/a/b?x=1&id=7%2F&id=8", &[]),
            request("/a/b?x=2", &[]),
        ),
        (
            HashBy::Header(name("X-User")),
            request("/", &[("x-user", "ada"), ("x-user", "eve")]),
            request("/", &[("x-user", "eve")]),
        ),
        (
            HashBy::Header(name("Host")),
            request("/", &[("host", "h.test")]),
            request("/", &[("host", "other.test")]),
        ),
        (
            HashBy::Cookie(name("sid")),
            request("/", &[("cookie", "sid=s1")]),
            request("/", &[("cookie", "xsid=s1; sid=s2")]),
        ),
        (
            HashBy::Query(name("id")),
            request("/z?id=7/", &[]),
            request("/z?ids=7/&id=9", &[]),
        ),
    ] {
        let key = hash(&by, &one);
        assert!(key.is_some(), "{by:?}");
        assert_eq!(key, hash(&by, &same), "{by:?}");
        assert!(hash(&by, &other).is_some(), "{by:?}");
        assert_ne!(key, hash(&by, &other), "{by:?}");
    }
    let bare = request("/a", &[("x-user", ""), ("cookie", "sid=; other=1")]);
    for by in [
        HashBy::Client,
        HashBy::Header(name("x-user")),
        HashBy::Header(name("host")),
        HashBy::Cookie(name("sid")),
        HashBy::Query(name("id")),
    ] {
        assert_eq!(hash(&by, &bare), None, "{by:?}");
    }

    let b = Balancer::new(endpoints(8), &[1; 8], Balancing::ConsistentHash, None)
        .hashing_by(&HashBy::Header(name("x-user")));
    let target = |client: IpAddr, r: &(http::Uri, http::HeaderMap)| {
        let a = b.pick(b.key(client, &r.1, &r.0), &Tried::default());
        a.expect("pick").address.clone()
    };
    let clients: Vec<IpAddr> = (1..=32u8).map(|i| [10, 1, 1, i].into()).collect();
    let apart: std::collections::HashSet<_> = clients.iter().map(|c| target(*c, &bare)).collect();
    assert!(apart.len() > 4, "by their addresses: {apart:?}");
    for c in clients {
        assert_eq!(target(c, &one), target(CLIENT, &one));
    }
}
