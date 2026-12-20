//! Bounded token buckets behind the edge rate limit rules.
use snapshot_protocol::edge::CountBy;
use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    time::Instant,
};

// Last refill, tokens left then, and the end of a fixed penalty.
type Bucket = (Instant, f64, Option<Instant>);
#[derive(Default)]
pub(super) struct Buckets {
    map: HashMap<Key, Bucket>,
    // Global and per-team bounds. Overflow only recycles the inserting
    // team's oldest bucket while it is over its own allocation, and never
    // a bucket that is still cooling down.
    order: HashMap<String, VecDeque<Key>>,
    teams: VecDeque<String>,
}
#[derive(Clone, Copy, Default, Debug, Hash, Eq, PartialEq)]
pub(super) struct Dimension {
    pub(super) by: CountBy,
    pub(super) ip: Option<IpAddr>,
    pub(super) hash: Option<[u8; 32]>,
    pub(super) cooldown: u32,
}
pub(super) type Key = (String, String, String, Dimension, bool, u32, u32, u32);
const TEAM_BUCKETS: usize = 10_000;
const MAX_BUCKETS: usize = 100_000;
// Buckets examined per insertion when the table is full. Bounds the work
// done under the lock; buckets passed over rotate to the back of their
// queue, so the next insertion examines different ones.
const EVICTION_SCAN: usize = 64;
#[derive(Debug, PartialEq)]
pub(super) enum Take {
    Allowed,
    Limited,
    // Allowed without a bucket, because the table had no room for one.
    Untracked,
}
impl Buckets {
    pub(super) fn take(&mut self, key: Key, now: Instant) -> Take {
        let (_, _, _, dimension, _, rate, period, burst) = key;
        if !self.map.contains_key(&key) {
            let team = &key.0;
            let mut budget = EVICTION_SCAN;
            let room = if self
                .order
                .get(team)
                .is_some_and(|q| q.len() >= TEAM_BUCKETS)
            {
                self.evict_from(team, &mut budget, now)
            } else if self.map.len() >= MAX_BUCKETS {
                self.evict_any(&mut budget, now)
            } else {
                true
            };
            // Every bucket examined is still cooling down. Evicting one
            // would hand its key a fresh burst before its penalty ends, and
            // refusing the new key would let a flood of addresses lock out
            // unrelated clients. So this one request passes without a
            // bucket, and the key's next request tries again.
            if !room {
                return Take::Untracked;
            }
            self.order
                .entry(team.clone())
                .or_insert_with(|| {
                    self.teams.push_back(team.clone());
                    VecDeque::new()
                })
                .push_back(key.clone());
        }
        let bucket = self.map.entry(key).or_insert((now, burst as f64, None));
        // The configured penalty is fixed. Traffic during it cannot extend it.
        if bucket.2.is_some_and(|until| now < until) {
            return Take::Limited;
        }
        let available = refilled(*bucket, now, rate, period, burst);
        let (last, tokens, blocked_until) = bucket;
        *tokens = available;
        *blocked_until = None;
        *last = now;
        if *tokens < 1.0 {
            if dimension.cooldown > 0 {
                *blocked_until =
                    now.checked_add(std::time::Duration::from_secs(dimension.cooldown.into()));
            }
            return Take::Limited;
        }
        *tokens -= 1.0;
        Take::Allowed
    }
    // A cooling bucket would refuse its key's next request. Dropping it
    // would reset the key to a full burst, so eviction skips it.
    fn cooling(&self, key: &Key, now: Instant) -> bool {
        let (_, _, _, _, _, rate, period, burst) = *key;
        self.map
            .get(key)
            .is_some_and(|&bucket| refilled(bucket, now, rate, period, burst) < 1.0)
    }
    // Evict the team's oldest bucket that is not cooling, examining at most
    // `budget` buckets. Returns whether one was evicted.
    fn evict_from(&mut self, team: &str, budget: &mut usize, now: Instant) -> bool {
        let Some(mut q) = self.order.remove(team) else {
            return false;
        };
        let mut evicted = false;
        let mut left = q.len();
        while *budget > 0 && left > 0 {
            *budget -= 1;
            left -= 1;
            let Some(old) = q.pop_front() else { break };
            if self.cooling(&old, now) {
                q.push_back(old);
            } else {
                self.map.remove(&old);
                evicted = true;
                break;
            }
        }
        if q.is_empty() {
            self.teams.retain(|t| t != team);
        } else {
            self.order.insert(team.to_string(), q);
        }
        evicted
    }
    // Global pressure: take teams round-robin, as before, and evict the
    // first bucket that is not cooling, sharing one scan budget.
    fn evict_any(&mut self, budget: &mut usize, now: Instant) -> bool {
        for _ in 0..self.teams.len() {
            let Some(team) = self.teams.pop_front() else {
                break;
            };
            self.teams.push_back(team.clone());
            if self.evict_from(&team, budget, now) {
                return true;
            }
            if *budget == 0 {
                break;
            }
        }
        false
    }
}
// Tokens available now: none during a fixed penalty, a full burst after it.
fn refilled(bucket: Bucket, now: Instant, rate: u32, period: u32, burst: u32) -> f64 {
    let (last, tokens, blocked_until) = bucket;
    match blocked_until {
        Some(until) if now < until => 0.0,
        Some(_) => burst as f64,
        None => (tokens
            + now.saturating_duration_since(last).as_secs_f64() * rate as f64 / period as f64)
            .min(burst as f64),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edge_security_bucket_refills_and_isolates() {
        let mut b = Buckets::default();
        let now = Instant::now();
        let mut k: Key = (
            "t".into(),
            "app".into(),
            "rule".into(),
            Dimension::default(),
            false,
            60,
            60,
            1,
        );
        assert_eq!(b.take(k.clone(), now), Take::Allowed);
        assert_eq!(b.take(k.clone(), now), Take::Limited);
        assert_eq!(
            b.take(k.clone(), now + std::time::Duration::from_secs(1)),
            Take::Allowed
        );
        k.1 = "other".into();
        assert_eq!(b.take(k, now), Take::Allowed);
    }

    fn bucket(team: &str, n: u32, burst: u32) -> Key {
        (
            team.into(),
            "w".into(),
            "r".into(),
            Dimension {
                ip: Some(IpAddr::V4(n.into())),
                ..Default::default()
            },
            false,
            1,
            60,
            burst,
        )
    }

    #[test]
    fn edge_security_team_pressure_preserves_other_buckets() {
        let mut b = Buckets::default();
        let now = Instant::now();
        let other = bucket("other", 0, 1);
        assert_eq!(b.take(other.clone(), now), Take::Allowed);
        for n in 0..10_002 {
            assert_eq!(b.take(bucket("busy", n, 2), now), Take::Allowed);
        }
        assert_eq!(b.map.len(), 10_001);
        assert_eq!(b.take(other, now), Take::Limited);
    }

    #[test]
    fn edge_security_team_eviction_keeps_cooling_buckets() {
        let mut b = Buckets::default();
        let now = Instant::now();
        let limited = bucket("t", u32::MAX, 1);
        assert_eq!(b.take(limited.clone(), now), Take::Allowed);
        assert_eq!(b.take(limited.clone(), now), Take::Limited);
        // Buckets with a token left fill the team's allocation and keep
        // recycling each other; the cooling bucket stays.
        for n in 0..10_050 {
            assert_eq!(b.take(bucket("t", n, 2), now), Take::Allowed);
        }
        assert_eq!(b.map.len(), 10_000);
        assert_eq!(b.take(limited, now), Take::Limited);
    }

    #[test]
    fn edge_security_eviction_keeps_fixed_penalties() {
        let mut b = Buckets::default();
        let now = Instant::now();
        let mut penalized = bucket("t", u32::MAX, 1);
        penalized.3.cooldown = 3600;
        assert_eq!(b.take(penalized.clone(), now), Take::Allowed);
        assert_eq!(b.take(penalized.clone(), now), Take::Limited);
        // Tokens alone would have refilled by now; the penalty still holds.
        let later = now + std::time::Duration::from_secs(600);
        for n in 0..10_050 {
            assert_eq!(b.take(bucket("t", n, 2), later), Take::Allowed);
        }
        assert_eq!(b.take(penalized.clone(), later), Take::Limited);
        // An expired penalty no longer protects the bucket.
        let expired = now + std::time::Duration::from_secs(3600);
        assert!(!b.cooling(&penalized, expired));
        assert_eq!(b.take(penalized, expired), Take::Allowed);
    }

    #[test]
    fn edge_security_full_cooling_table_admits_new_keys_untracked() {
        let mut b = Buckets::default();
        let now = Instant::now();
        for n in 0..10_000 {
            assert_eq!(b.take(bucket("t", n, 1), now), Take::Allowed);
        }
        // No bucket can be recycled without ending a cooldown early, so a
        // new key passes without one, every time, and the table is unchanged.
        let new = bucket("t", 10_000, 1);
        for _ in 0..3 {
            assert_eq!(b.take(new.clone(), now), Take::Untracked);
        }
        assert_eq!(b.map.len(), 10_000);
        for n in 0..10_000 {
            assert_eq!(b.take(bucket("t", n, 1), now), Take::Limited);
        }
        // Once cooldowns end, the key gets a bucket and is limited by it.
        let later = now + std::time::Duration::from_secs(60);
        assert_eq!(b.take(new.clone(), later), Take::Allowed);
        assert_eq!(b.take(new, later), Take::Limited);
        assert_eq!(b.map.len(), 10_000);
    }

    #[test]
    fn edge_security_global_eviction_keeps_cooling_buckets() {
        let mut b = Buckets::default();
        let now = Instant::now();
        let limited = bucket("a", u32::MAX, 1);
        assert_eq!(b.take(limited.clone(), now), Take::Allowed);
        assert_eq!(b.take(limited.clone(), now), Take::Limited);
        for n in 0..100_100u32 {
            let team = format!("b{}", n % 11);
            assert_eq!(b.take(bucket(&team, n, 2), now), Take::Allowed);
        }
        assert_eq!(b.map.len(), 100_000);
        assert_eq!(b.take(limited, now), Take::Limited);
    }

    #[test]
    fn fixed_cooldown_does_not_slide() {
        let key: Key = (
            "t".into(),
            "app".into(),
            "r".into(),
            Dimension {
                cooldown: 10,
                ..Default::default()
            },
            false,
            100,
            1,
            1,
        );
        let mut buckets = Buckets::default();
        let start = Instant::now();
        for (seconds, accepted) in [
            (0, Take::Allowed),
            (0, Take::Limited),
            (1, Take::Limited),
            (9, Take::Limited),
            (10, Take::Allowed),
        ] {
            assert_eq!(
                buckets.take(key.clone(), start + std::time::Duration::from_secs(seconds)),
                accepted
            );
        }
    }
}
