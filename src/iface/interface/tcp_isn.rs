//! Hosted TCP initial sequence numbers (RFC 9293, section 3.4.1).

use ring::hmac;
#[cfg(not(test))]
use ring::rand;

use crate::time::Instant;
use crate::wire::{IpAddress, IpEndpoint, TcpSeqNumber};

pub(super) struct TcpIsn {
    key: hmac::Key,
    last_tick: Option<i64>,
}

impl TcpIsn {
    #[cfg(not(test))]
    pub(super) fn new() -> Self {
        use rand::SecureRandom;
        let mut secret = [0; 32];
        // Never fall back to a predictable sequence generator on entropy failure.
        rand::SystemRandom::new()
            .fill(&mut secret)
            .expect("OS entropy unavailable for TCP initial sequence numbers");
        Self::with_key(&secret)
    }

    fn with_key(secret: &[u8; 32]) -> Self {
        Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, secret),
            last_tick: None,
        }
    }

    pub(super) fn generate(
        &mut self,
        now: Instant,
        local: IpEndpoint,
        remote: IpEndpoint,
    ) -> TcpSeqNumber {
        // ISN = M + F(local address, local port, remote address, remote port, secret).
        // M normally advances every four microseconds. Ensure progress even if
        // multiple connections are opened at the same poll timestamp.
        let tick = now.total_micros().div_euclid(4);
        let tick = self.last_tick.map_or(tick, |last| tick.max(last + 1));
        self.last_tick = Some(tick);

        let mut mac = hmac::Context::with_key(&self.key);
        for endpoint in [local, remote] {
            match endpoint.addr {
                #[cfg(feature = "proto-ipv4")]
                IpAddress::Ipv4(addr) => {
                    mac.update(&[4]);
                    mac.update(&addr.octets());
                }
                #[cfg(feature = "proto-ipv6")]
                IpAddress::Ipv6(addr) => {
                    mac.update(&[6]);
                    mac.update(&addr.octets());
                }
            }
            mac.update(&endpoint.port.to_be_bytes());
        }
        let tag = mac.sign();
        let offset = u32::from_be_bytes(tag.as_ref()[..4].try_into().unwrap());
        TcpSeqNumber(offset.wrapping_add(tick as u32) as i32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "proto-ipv4")]
    #[test]
    fn ipv4_tuple_and_monotonic_clock() {
        let mut isn = TcpIsn::with_key(&[42; 32]);
        let local = IpEndpoint::new(IpAddress::v4(192, 0, 2, 1), 12345);
        let remote = IpEndpoint::new(IpAddress::v4(198, 51, 100, 2), 443);
        // Independently calculated HMAC-SHA256 vector; the 4-us clock is added.
        let first = isn.generate(Instant::from_micros(400), local, remote);
        assert_eq!(first.0 as u32, 0x5b5a44df);
        let different_port = IpEndpoint::new(remote.addr, 444);
        assert_eq!(
            isn.generate(Instant::from_micros(400), local, different_port).0 as u32,
            0xcbdda4f2,
        );
        assert_eq!(
            isn.generate(Instant::from_micros(400), local, remote),
            first + 2,
        );
        assert_eq!(
            isn.generate(Instant::from_micros(399), local, remote),
            first + 3,
        );
        assert_eq!(
            isn.generate(Instant::from_micros(440), local, remote),
            first + 10,
        );
    }

    #[cfg(feature = "proto-ipv6")]
    #[test]
    fn ipv6_tuple_is_bound_to_secret_and_direction() {
        let mut isn = TcpIsn::with_key(&[42; 32]);
        let local = IpEndpoint::new(IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 12345);
        let remote = IpEndpoint::new(IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2), 443);
        let now = Instant::from_micros(400);
        let first = isn.generate(now, local, remote);
        assert_eq!(first.0 as u32, 0xe1b83907);
        assert_ne!(TcpIsn::with_key(&[43; 32]).generate(now, local, remote), first);
        assert_ne!(TcpIsn::with_key(&[42; 32]).generate(now, remote, local), first);
    }
}
