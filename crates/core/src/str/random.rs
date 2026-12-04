use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use ulid::Ulid;
use uuid::Uuid;

const LETTERS: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "~!#$%^&*()-_.,<>?/\\{}[]|:;";

/// Generates a random string of `length` letters and digits.
///
/// ```
/// let token = laravel::str::random(40);
///
/// assert_eq!(token.len(), 40);
/// assert!(token.chars().all(|c| c.is_ascii_alphanumeric()));
/// ```
///
/// # Panics
///
/// Panics when the operating system can't provide random bytes.
#[must_use]
pub fn random(length: usize) -> String {
    try_random(length).expect("the operating system couldn't provide random bytes")
}

/// Generates a random string of letters and digits, as [`random`] does, and returns an error
/// instead of panicking.
///
/// # Errors
///
/// Fails when the operating system can't provide random bytes.
pub fn try_random(length: usize) -> Result<String, getrandom::Error> {
    const ALPHABET: &[u8; 62] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    // Bytes at or above the largest multiple of 62 would favor the first characters, so they're skipped...
    const LIMIT: u8 = 248;

    // Each draw fills a buffer, so a session ID or CSRF token costs one system call, not one per character.
    let mut string = String::with_capacity(length);
    let mut bytes = [0; 64];
    while string.len() < length {
        getrandom::fill(&mut bytes)?;
        let missing = length - string.len();
        string.extend(
            bytes
                .iter()
                .filter(|&&byte| byte < LIMIT)
                .take(missing)
                .map(|&byte| char::from(ALPHABET[usize::from(byte % 62)])),
        );
    }

    Ok(string)
}

/// Generates a random password of `length` characters from letters, digits, and symbols.
///
/// When `length` is 3 or more, the password has at least one of each.
///
/// ```
/// let password = laravel::str::password(32);
///
/// assert_eq!(password.chars().count(), 32);
/// assert!(password.chars().any(|c| c.is_ascii_digit()));
/// ```
///
/// # Panics
///
/// Panics when the operating system can't provide random bytes.
#[must_use]
pub fn password(length: usize) -> String {
    let pools: [Vec<char>; 3] = [LETTERS, DIGITS, SYMBOLS].map(|pool| pool.chars().collect());
    let all: Vec<char> = pools.concat();

    let mut password: Vec<char> = shuffled(pools.iter().collect())
        .into_iter()
        .take(length)
        .map(|pool| pick(pool))
        .collect();
    while password.len() < length {
        password.push(pick(&all));
    }

    shuffled(password).into_iter().collect()
}

/// Generates a random version 4 UUID.
///
/// ```
/// let id = laravel::str::uuid();
///
/// assert_eq!(id.get_version_num(), 4);
/// ```
///
/// # Panics
///
/// Panics when the operating system can't provide random bytes.
#[must_use]
pub fn uuid() -> Uuid {
    uuid::Builder::from_random_bytes(bytes()).into_uuid()
}

/// Generates a version 7 UUID, which holds the system time in milliseconds followed by random
/// bits.
///
/// IDs sort by the millisecond they were created in. Within a process, IDs from the same
/// millisecond keep increasing too: each one adds a random amount to the bits after the
/// timestamp of the one before it, as RFC 9562 section 6.2 describes, so rows keyed by these IDs
/// come back in the order they were created even when they share a millisecond.
///
/// ```
/// let first = laravel::str::uuid7();
/// let second = laravel::str::uuid7();
///
/// assert!(second > first);
/// ```
///
/// # Panics
///
/// Panics when the operating system can't provide random bytes.
#[must_use]
pub fn uuid7() -> Uuid {
    // The 74 bits after the version and variant: 12 in `rand_a`, then 62 in `rand_b`...
    const RANDOM_BITS: u32 = 74;
    const RANDOM_MASK: u128 = (1 << RANDOM_BITS) - 1;
    // A fresh millisecond starts the random bits below their halfway point, leaving room to grow...
    const START_MASK: u128 = RANDOM_MASK >> 1;

    static LAST: Mutex<(u64, u128)> = Mutex::new((0, 0));

    let now = milliseconds();
    let mut last = LAST.lock().unwrap_or_else(PoisonError::into_inner);
    let (millis, random) = if now > last.0 {
        (now, u128::from_be_bytes(bytes()) & START_MASK)
    } else {
        // The clock hasn't moved past the last ID's millisecond, or moved back, so that millisecond
        // is used again with a larger random part. A random step keeps the next ID hard to guess...
        let step = 1 + u128::from(u32::from_be_bytes(bytes()) & 0x00ff_ffff);
        match last.1.checked_add(step).filter(|random| *random <= RANDOM_MASK) {
            Some(random) => (last.0, random),
            None => (last.0 + 1, u128::from_be_bytes(bytes()) & START_MASK),
        }
    };
    *last = (millis, random);
    drop(last);

    let timestamp = u128::from(millis & 0xffff_ffff_ffff) << 80;
    let rand_a = (random >> 62) << 64;
    let rand_b = random & ((1 << 62) - 1);

    Uuid::from_u128(timestamp | (0x7 << 76) | rand_a | (0b10 << 62) | rand_b)
}

/// Generates a ULID, a 26-character ID that holds the system time in milliseconds followed by
/// random bits.
///
/// IDs sort by the millisecond they were created in, and IDs from the same millisecond sort in
/// random order.
///
/// ```
/// let id = laravel::str::ulid();
///
/// assert_eq!(id.to_string().len(), 26);
/// ```
///
/// # Panics
///
/// Panics when the operating system can't provide random bytes.
#[must_use]
pub fn ulid() -> Ulid {
    Ulid::from_parts(milliseconds(), u128::from_be_bytes(bytes()))
}

fn milliseconds() -> u64 {
    let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();

    u64::try_from(since_epoch.as_millis()).unwrap_or(u64::MAX)
}

fn bytes<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).expect("the operating system couldn't provide random bytes");
    bytes
}

fn pick<T: Copy>(items: &[T]) -> T {
    items[below(items.len()).expect("the operating system couldn't provide random bytes")]
}

fn shuffled<T>(mut items: Vec<T>) -> Vec<T> {
    for last in (1..items.len()).rev() {
        let other = below(last + 1).expect("the operating system couldn't provide random bytes");
        items.swap(last, other);
    }

    items
}

fn below(bound: usize) -> Result<usize, getrandom::Error> {
    let bound = u64::try_from(bound).expect("a bound fits in 64 bits");
    // Numbers in the last partial run of `bound` would favor the smallest results, so draw again...
    let limit = u64::MAX - u64::MAX % bound;
    loop {
        let number = getrandom::u64()?;
        if number < limit {
            return Ok(usize::try_from(number % bound).expect("the result is below a usize"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_strings_use_every_letter_and_digit() {
        let string = random(4000);

        assert_eq!(string.len(), 4000);
        for c in LETTERS.chars().chain(DIGITS.chars()) {
            assert!(string.contains(c), "{c} is missing");
        }
        assert!(string.chars().all(|c| c.is_ascii_alphanumeric()));
    }

    #[test]
    fn passwords_include_each_kind_of_character() {
        for _ in 0..50 {
            let password = password(3);

            assert_eq!(password.chars().count(), 3);
            assert!(password.chars().any(|c| LETTERS.contains(c)));
            assert!(password.chars().any(|c| DIGITS.contains(c)));
            assert!(password.chars().any(|c| SYMBOLS.contains(c)));
        }
        assert_eq!(password(0), "");
        assert_eq!(password(1).chars().count(), 1);
    }

    #[test]
    fn identifiers_carry_their_version_and_time() {
        let before = milliseconds();
        let (v4, v7, ulid) = (uuid(), uuid7(), ulid());

        assert_eq!(v4.get_version_num(), 4);
        assert_eq!(v7.get_version_num(), 7);
        let (seconds, nanos) = v7.get_timestamp().expect("a v7 UUID has a timestamp").to_unix();
        assert!(seconds * 1000 + u64::from(nanos / 1_000_000) >= before);
        assert!(ulid.timestamp_ms() >= before);
        assert_ne!(uuid(), v4);
    }

    #[test]
    fn version_7_uuids_increase_within_a_millisecond() {
        let ids: Vec<Uuid> = (0..10_000).map(|_| uuid7()).collect();

        for pair in ids.windows(2) {
            assert!(pair[1] > pair[0], "{} came after {}", pair[1], pair[0]);
            assert!(pair[1].to_string() > pair[0].to_string());
        }
        assert!(
            ids.windows(2)
                .any(|pair| pair[0].as_bytes()[..6] == pair[1].as_bytes()[..6])
        );
        for id in &ids {
            assert_eq!(id.get_version_num(), 7);
            assert_eq!(id.get_variant(), uuid::Variant::RFC4122);
        }
    }

    #[test]
    fn version_7_uuids_increase_across_threads() {
        let threads: Vec<_> = (0..8)
            .map(|_| std::thread::spawn(|| (0..2_000).map(|_| uuid7()).collect::<Vec<_>>()))
            .collect();
        let mut all = Vec::new();
        for thread in threads {
            let ids = thread.join().expect("the thread finished");
            assert!(ids.windows(2).all(|pair| pair[1] > pair[0]));
            all.extend(ids);
        }

        let count = all.len();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), count);
    }
}
