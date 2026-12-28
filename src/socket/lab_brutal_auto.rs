//! Round-based automatic wire-send target for Brutal, using payload delivery evidence. The TCP socket continues
//! to own flow control, pacing, loss detection and retransmission.
use super::{Instant, lab_delivery::RateSample};

#[path = "../verified/smart_brutal.rs"]
pub(super) mod smart_math;

const BW_ROUNDS: usize = 10;
// On a sub-millisecond path a train's compressed ACKs can look several
// times faster than sustained delivery. Retain normal RTT-based sampling
// on WAN paths; aggregate local-path delivery over a real time interval.
const SHORT_RATE_WINDOW_US: u64 = 10_000;
// Wall-clock time constant, not a rate ceiling. Update every ten ms.
const SHORT_SMOOTH_TAU_US: u64 = 50_000;

#[derive(Debug, Default)]
struct ShortRateWindow {
    baseline: Option<(Instant, u64)>,
    last: Option<Instant>,
    demand: bool,
    smoothed: u64,
}
impl ShortRateWindow {
    fn sample(&mut self, now: Instant, delivered: u64, mut sample: RateSample,
        app_limited: bool) -> Option<RateSample> {
        let gap = self.last.map(|last| now.total_micros() as i128 - last.total_micros() as i128);
        self.last=Some(now);
        if gap.is_some_and(|gap| gap<0 || gap>i128::from(SHORT_RATE_WINDOW_US*4)) {
            self.baseline=None;
            self.demand=false;
        }
        let (at,prior)=*self.baseline.get_or_insert((now,delivered));
        self.demand |= !app_limited;
        let elapsed=now.total_micros() as i128 - at.total_micros() as i128;
        if elapsed<i128::from(SHORT_RATE_WINDOW_US) || delivered<prior {return None;}
        self.baseline=Some((now,delivered));
        let elapsed=elapsed as u64;
        let rate=smart_math::scaled(delivered-prior,8_000_000,elapsed);
        sample.prior=prior;
        sample.app_limited=!core::mem::take(&mut self.demand);
        // App-limited and intentionally drained intervals must not lower
        // capacity, nor may a compressed idle-tail burst increase history.
        if !sample.app_limited && rate!=0 {
            if self.smoothed==0 {self.smoothed=rate;}
            else {
                let duration=elapsed.min(SHORT_SMOOTH_TAU_US) as u128;
                let tau=SHORT_SMOOTH_TAU_US as u128;
                self.smoothed=((self.smoothed as u128*tau+rate as u128*duration)/(tau+duration)) as u64;
            }
        }
        sample.bps=self.smoothed;
        Some(sample)
    }
}

const STARTUP_GAIN: u64 = 2885;
const GAIN_UNIT: u64 = 1000;
const CYCLE_GAIN: [u64; 8] = [1250, 750, 1000, 1000, 1000, 1000, 1000, 1000];

/// Convert a payload delivery model to the data pacer's IP-wire units.
/// Both cumulative counters come from the *sender* at the same instant:
/// unique data originally dispatched, and bytes charged by the pacer
/// (headers, ordinary repairs, optional copies and repair parity).
/// Never divide by a contemporaneous ACK delta: that would mistake RTT,
/// ACK compression, or a growing flight for transmission overhead.
#[derive(Debug, Default)]
pub(super) struct WireCost {
    baseline: Option<(i64,u64,u64)>,
    recent: [(u64,u64);4], // unique payload, charged IP-layer bytes
    slot: usize,
    unique: u64,
    wire: u64,
    congested_interval: bool,
    previous_congested_interval: bool,
}

impl WireCost {
    pub(super) fn observe(&mut self, at: i64, unique: u64, wire: u64, rtt_us: u64, mss: usize) {
        self.observe_qualified(at,unique,wire,rtt_us,mss,false);
    }

    fn observe_qualified(&mut self, at:i64, unique:u64, wire:u64, rtt_us:u64, mss:usize, queue_pressure:bool) {
        let (then, u0, w0) = *self.baseline.get_or_insert((at,0,0));
        if at < then || unique < u0 || wire < w0 { return; }
        self.congested_interval |= queue_pressure;
        if (at as i128 - then as i128) < i128::from(rtt_us.max(1_000_000)) { return; }
        self.baseline=Some((at,unique,wire));
        let (u,w)=(unique-u0,wire-w0);
        let congested=core::mem::take(&mut self.congested_interval);
        // Loss repair generated during a congested interval can extend well
        // into the next interval after RTT has returned to normal.
        let previous=core::mem::replace(&mut self.previous_congested_interval,congested);
        if congested || previous { return; }
        // A repair-only or tiny tail window is not a representative cost
        // per new byte. Hold the previous measured ratio, never inflate
        // the estimate by dividing a long repair-only burst by near zero.
        if u < (mss.max(1) as u64).saturating_mul(50) || w < u { return; }
        self.recent[self.slot]=(u,w);
        self.slot=(self.slot+1)%self.recent.len();
        // Disjoint intervals of monotone lifetime counters.
        self.unique=self.recent.iter().map(|x|x.0).sum();
        self.wire=self.recent.iter().map(|x|x.1).sum();
    }

    pub(super) fn gross(&self, payload_bps:u64)->u64 {
        if self.unique==0 {payload_bps}
        else {smart_math::scaled(payload_bps,self.wire,self.unique)}
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Config {
    pub initial: u64,
    pub floor: u64,
    pub historical_bps: u64,
}

use smart_math::Phase;

#[derive(Clone, Copy, Debug)]
pub(super) struct Feedback {
    pub delivered: u64,
    pub sample: RateSample,
    pub prior_flight: u64,
    pub flight: u64,
    pub transport_rtt_us: u64,
    pub lost: u64,
}

#[derive(Debug)]
pub(super) struct AutoRate {
    pub config: Config,
    pub target: u64,
    wire_cost: WireCost,
    short_rate: ShortRateWindow,
    startup_floor: u64,
    starting_peak: u64,
    phase: Phase,
    phase_at: Option<Instant>,
    last_startup_demand_at: Option<Instant>,
    phase_loss: u64,
    next_round: Option<u64>,
    round: usize,
    recent: [u64; BW_ROUNDS],
    min_rtt_us: u64,
    startup_rate: u64,
    plateau_rounds: u8,
    round_peak: u64,
    previous_peak: u64,
    history_peak: u64,
    verified_round_peak: u64,
    remembered_peak: u64,
    samples: u64,
    rises: u64,
    cuts: u64,
}

impl AutoRate {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            target: config.initial,
            wire_cost: WireCost::default(),
            short_rate: ShortRateWindow::default(),
            startup_floor: config.initial,
            starting_peak: config.historical_bps,
            phase: Phase::Startup,
            phase_at: None,
            last_startup_demand_at: None,
            phase_loss: 0,
            next_round: None,
            round: 0,
            recent: [0; BW_ROUNDS],
            min_rtt_us: 0,
            startup_rate: 0,
            plateau_rounds: 0,
            round_peak: 0,
            previous_peak: 0,
            history_peak: 0,
            verified_round_peak: 0,
            remembered_peak: config.historical_bps,
            samples: 0,
            rises: 0,
            cuts: 0,
        }
    }

    /// Seed a fresh connection, without modifying the explicitly configured
    /// base policy. Reusing this socket for a different path must not carry
    /// its previous path's learned value across reset.
    pub(super) fn seed_path(&mut self, verified_bps: u64) {
        (self.starting_peak,self.startup_floor,self.target,self.remembered_peak)=
            smart_math::seed_path(self.config.initial,self.starting_peak,
                self.startup_floor,self.target,self.remembered_peak,verified_bps);
    }

    /// Manual priming uses the same connection-local seed as automatic
    /// interface history. Never promote a path into the reusable config.
    pub(super) fn prime_path(&mut self,verified_bps:u64)->bool {
        if verified_bps<=self.starting_peak {return false;}
        self.seed_path(verified_bps);
        true
    }

    pub(super) fn remember_path_peak(&mut self, verified_bps: u64) {
        // An active connection uses shared knowledge for its next probe, not
        // as an instantaneous replacement for its measured current capacity.
        self.remembered_peak = smart_math::remember_peak(self.remembered_peak,verified_bps);
    }

    pub(super) fn history_state(&self) -> (usize, u64) {
        (self.round, self.verified_round_peak)
    }

    fn gain(&self) -> u64 {
        match self.phase {
            Phase::Startup => STARTUP_GAIN,
            Phase::Drain => GAIN_UNIT * GAIN_UNIT / STARTUP_GAIN,
            Phase::ProbeBw(index) => CYCLE_GAIN[index],
        }
    }

    fn set_phase(&mut self, phase: Phase, now: Instant, lost: u64) {
        self.phase = phase;
        self.phase_at = Some(now);
        self.phase_loss = lost;
    }

    fn bw(&self) -> u64 {
        // Preserve the existing recent-peak model, but short-path
        // inputs now represent smoothed unique delivery, not ACK bursts.
        smart_math::max_rate(&self.recent)
    }

    fn scaled(value: u64, multiplier: u64, divisor: u64) -> u64 {
        smart_math::scaled(value,multiplier,divisor)
    }

    #[cfg(test)]
    fn observe_wire_cost(&mut self, now: Instant, unique: u64, wire: u64, rtt_us: u64, mss: usize) {
        self.observe_path(now, unique, wire, rtt_us, mss, 0, 0);
    }

    pub(super) fn observe_path(&mut self, now:Instant, unique:u64, wire:u64, min_rtt:u64, mss:usize, rack_rtt:u64, lost:u64) {
        // A delayed repair backlog is not evidence of greater bottleneck capacity.
        // Use the independent smoothed RACK RTT and a quarter-RTT queue allowance.
        let pressure=min_rtt!=0 && rack_rtt>min_rtt.saturating_add((min_rtt/4).max(5_000));
        self.wire_cost.observe_qualified(now.total_micros(),unique,wire,min_rtt,mss,pressure);
        if pressure && self.bw()!=0 && matches!(self.phase,Phase::Startup | Phase::ProbeBw(0)) {
            let phase=if self.phase==Phase::Startup {Phase::Drain} else {Phase::ProbeBw(1)};
            self.set_phase(phase,now,lost);
            let target=self.wire_cost.gross(Self::scaled(self.bw(),self.gain(),GAIN_UNIT)).max(self.config.floor);
            smart_math::commit_target(&mut self.target,&mut self.rises,&mut self.cuts,target);
        }

    }

    pub(super) fn wire_cost_stats(&self)->[u64;2] {
        [self.wire_cost.unique,self.wire_cost.wire]
    }

    pub fn observe(&mut self, now: Instant, f: Feedback) {
        let mut s = f.sample;
        if f.transport_rtt_us != 0 && f.transport_rtt_us < SHORT_RATE_WINDOW_US {
            let app_limited=s.app_limited || matches!(self.phase,Phase::Drain | Phase::ProbeBw(1));
            match self.short_rate.sample(now,f.delivered,s,app_limited) {
                Some(sample)=>s=sample,
                None=>{self.drain_on_ack(now,f.flight,f.transport_rtt_us,f.lost);return;}
            }
        } else {
            self.short_rate=ShortRateWindow::default();
        }
        if s.bps == 0 {
            self.drain_on_ack(now,f.flight,f.transport_rtt_us,f.lost);
            return;
        }
        // Eligibility belongs to the delivery sample, not the queue when its ACK arrives.
        // A deliberate drain is rate-limited by us, not a measurement of
        // path capacity. Do not age the filter using our own reduced rate.
        let app_limited = s.app_limited || matches!(self.phase, Phase::Drain | Phase::ProbeBw(1));
        // The transport minimum comes from the independent cumulative-ACK
        // RTT clock (Karn's rule), not from SACK delivery-rate intervals.
        // A reordered/ambiguous delivery sample must not permanently shrink BDP.
        if f.transport_rtt_us != 0 {
            self.min_rtt_us = f.transport_rtt_us;
        } else if s.rtt_us != 0 {
            self.min_rtt_us = if self.min_rtt_us == 0 { s.rtt_us } else { self.min_rtt_us.min(s.rtt_us) };
        }

        if smart_math::round_due(self.next_round,s.prior) {
            self.next_round = Some(f.delivered);
            if smart_math::qualifies_round(app_limited,self.round_peak) {
                // Close and age the previous qualified delivery round. Idle
                // and app-limited ACKs do not retire the path's bandwidth.
                (self.verified_round_peak,self.history_peak,self.previous_peak)=
                    smart_math::close_round(self.round_peak,self.previous_peak,self.history_peak);
                if self.phase == Phase::Startup {
                    let bw=self.bw();
                    let (rate,plateau,exit)=smart_math::startup_round(self.startup_rate,bw,self.plateau_rounds);
                    self.startup_rate=rate;
                    self.plateau_rounds=plateau;
                    if exit {self.set_phase(Phase::Drain,now,f.lost);}
                }
                self.round=smart_math::advance_round(&mut self.recent,self.round);
                self.round_peak=0;
            }
        }

        let before_bw = self.bw();
        if !(self.short_rate.smoothed!=0 && app_limited) && smart_math::record_sample(&mut self.recent,self.round,&mut self.remembered_peak,
            &mut self.round_peak,before_bw,s.bps,app_limited) {
            self.samples=self.samples.saturating_add(1);
        }
        let bw = self.bw();
        if bw == 0 || self.min_rtt_us == 0 { return; }

        let bdp = Self::scaled(bw, self.min_rtt_us, 8_000_000);
        let probe_rate = Self::scaled(bw, CYCLE_GAIN[0], GAIN_UNIT);
        let use_remembered_peak = self.remembered_peak > probe_rate;
        // A short path's filtered estimate cannot observe a sub-window
        // probe. Allow the up-probe to persist through the smoothing horizon;
        // BDP still uses the real transport RTT, and queue pressure can end
        // the probe immediately via observe_path.
        let observation_us=if self.phase==Phase::ProbeBw(0) && self.short_rate.smoothed!=0 {
            self.min_rtt_us.max(SHORT_SMOOTH_TAU_US)
        } else {self.min_rtt_us};
        let one_rtt=smart_math::one_rtt(now.total_micros(),self.phase_at.map(|at|at.total_micros()),observation_us);
        let probe_bdp=if self.phase==Phase::ProbeBw(0) && one_rtt {
            Self::scaled(bdp,CYCLE_GAIN[0],GAIN_UNIT)
        } else {0};
        let next=smart_math::feedback_phase(self.phase,true,bw,self.min_rtt_us,one_rtt,
            use_remembered_peak,f.lost,self.phase_loss,f.prior_flight,probe_bdp,f.flight,bdp);
        if next!=self.phase {self.set_phase(next,now,f.lost);}


        // An under-supplied application cannot complete a capacity plateau
        // round. If it remains under-supplied for a full measured RTT, do
        // not keep the aggressive Startup gain indefinitely. Preserve the
        // bandwidth estimate and cold-start floor; resume probing on the
        // next demand-qualified sample, rather than cutting the estimate.
        if self.phase == Phase::Startup && !app_limited {
            self.last_startup_demand_at = Some(now);
        }
        let startup_idle = self.phase == Phase::Startup && app_limited
            && smart_math::one_rtt(now.total_micros(),
                self.last_startup_demand_at.map(|at| at.total_micros()), self.min_rtt_us);
        let rate = Self::scaled(bw, if startup_idle { GAIN_UNIT } else { self.gain() }, GAIN_UNIT);
        // Filtering, history, and the phase BDP remain in unique payload
        // units. Convert only the final pacing budget (and payload prior).
        let target=smart_math::target_for_phase(self.wire_cost.gross(rate),self.phase==Phase::Startup,
            self.phase==Phase::ProbeBw(0),self.startup_floor,self.wire_cost.gross(self.remembered_peak),self.config.floor);
        smart_math::commit_target(&mut self.target,&mut self.rises,&mut self.cuts,target);
    }

    /// Ambiguous/retransmitted data is still valid evidence that the pipe
    /// drained. Do not wait for a bandwidth sample that Karn's rule suppresses.
    pub(super) fn drain_on_ack(&mut self, now: Instant, flight: u64, transport_rtt_us: u64, lost: u64) {
        if transport_rtt_us != 0 { self.min_rtt_us = transport_rtt_us; }
        let bw = self.bw();
        let bdp=Self::scaled(bw,self.min_rtt_us,8_000_000);
        let next=smart_math::feedback_phase(self.phase,false,bw,self.min_rtt_us,false,false,
            lost,self.phase_loss,0,0,flight,bdp);
        if next!=self.phase {
            self.set_phase(next,now,lost);
            let target=self.wire_cost.gross(bw).max(self.config.floor);
            smart_math::commit_target(&mut self.target,&mut self.rises,&mut self.cuts,target);
        }
    }

    pub(super) fn startup(&self) -> bool { self.phase == Phase::Startup }

    pub fn stats(&self) -> [u64; 5] {
        [self.bw(), self.history_peak, self.samples, self.rises, self.cuts]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn auto() -> AutoRate {
        AutoRate::new(Config {initial:24_000_000, floor:1_000_000, historical_bps:0})
    }
    fn feedback(i: u64, bps: u64, app: bool, flight: u64) -> Feedback {
        Feedback {
            delivered: (i+1)*1000, prior_flight: flight, flight, transport_rtt_us:300_000,
            sample:RateSample {bps, prior:i*1000, rtt_us:300_000, app_limited:app},
            lost:0,
        }
    }
    #[test]
    fn short_path_uses_elapsed_unique_delivery_not_compressed_ack_peak() {
        let mut a=auto();
        a.set_phase(Phase::ProbeBw(2),Instant::ZERO,0);
        let mut f=feedback(0,8_000_000_000,false,0);
        f.transport_rtt_us=500;
        a.observe(Instant::ZERO,f);
        for i in 1..10 {
            f.delivered=1000+i*250_000;
            a.observe(Instant::from_millis(i as i64),f);
        }
        assert_eq!(a.bw(),0);
        f.delivered=2_501_000;
        a.observe(Instant::from_millis(10),f);
        assert_eq!(a.bw(),2_000_000_000);
    }

    #[test]
    fn short_path_smooth_rate_tracks_sustained_delivery_not_spikes_or_idle() {
        let mut w=ShortRateWindow::default();
        let f=feedback(0,1,false,0);
        assert!(w.sample(Instant::ZERO,0,f.sample,false).is_none());
        let update=|w:&mut ShortRateWindow,ms,delivered,app| {
            w.sample(Instant::from_millis(ms),delivered,f.sample,app).unwrap().bps
        };
        assert_eq!(update(&mut w,10,2_500_000,false),2_000_000_000);
        // 10 Gbps compressed confirmation burst raises EMA, not max.
        let peak=update(&mut w,20,15_000_000,false);
        assert!(peak>2_000_000_000 && peak<4_000_000_000);
        assert_eq!(update(&mut w,30,15_010_000,true),peak);
        // A sustained 2 Gbps rate returns toward the true observation.
        let settled=update(&mut w,40,17_510_000,false);
        assert!(settled<peak && settled>2_000_000_000);
    }

    #[test]
    fn short_probe_observes_through_smoothing_horizon_and_keeps_real_bdp() {
        let mut a=auto();
        a.set_phase(Phase::ProbeBw(0),Instant::ZERO,0);
        let mut f=feedback(0,2_000_000_000,false,1_000_000);
        f.transport_rtt_us=500;
        a.observe(Instant::ZERO,f);
        for ms in [10,20,30,40] {
            f.delivered=1000+ms as u64*250_000;
            f.lost=1;
            a.observe(Instant::from_millis(ms),f);
            assert_eq!(a.phase,Phase::ProbeBw(0));
            assert_eq!(a.min_rtt_us,500);
        }
        f.delivered=12_501_000;
        a.observe(Instant::from_millis(50),f);
        assert_eq!(a.phase,Phase::ProbeBw(1));
        a.set_phase(Phase::ProbeBw(0),Instant::from_millis(60),1);
        a.observe_path(Instant::from_millis(61),13_000_000,14_000_000,500,1400,7_000,1);
        assert_eq!(a.phase,Phase::ProbeBw(1));
    }

    #[test]
    fn actual_wire_cost_converts_payload_without_modifying_history_or_bdp() {
        let mut a=auto();
        a.set_phase(Phase::ProbeBw(2),Instant::ZERO,0);
        a.observe_wire_cost(Instant::ZERO,0,0,300_000,1400);
        a.observe_wire_cost(Instant::from_millis(1000),800_000,1_000_000,300_000,1400);
        a.observe(Instant::from_millis(1000),feedback(0,800_000_000,false,0));
        assert_eq!(a.stats()[0],800_000_000);
        assert_eq!(a.target,1_000_000_000);
        // 1.25x probing is applied once to the gross budget.
        a.set_phase(Phase::ProbeBw(7),Instant::from_millis(1000),0);
        a.observe(Instant::from_millis(1300),feedback(1,800_000_000,false,0));
        assert_eq!(a.target,1_250_000_000);
    }

    #[test]
    fn wire_cost_uses_matched_sender_counters_and_ignores_repair_only_tail() {
        let mut c=WireCost::default();
        c.observe(0,0,0,300_000,1400);
        c.observe(1_000_000,800_000,1_000_000,300_000,1400);
        assert_eq!(c.gross(800_000_000),1_000_000_000);
        c.observe(2_000_000,800_000,1_200_000,300_000,1400);
        assert_eq!(c.gross(800_000_000),1_000_000_000);
        c.observe(1_500_000,1_000_000,1_400_000,300_000,1400);
        assert_eq!(c.gross(800_000_000),1_000_000_000);
        c.observe(3_000_000,1_600_000,2_040_000,300_000,1400);
        assert_eq!((c.unique,c.wire),(1_600_000,1_840_000));
        assert_eq!(c.gross(800_000_000),920_000_000);
    }

    #[test]
    fn congested_and_post_congestion_cost_intervals_are_not_capacity_evidence() {
        let mut c=WireCost::default();
        c.observe_qualified(0,0,0,300_000,1400,false);
        c.observe_qualified(1_000_000,1_000_000,1_200_000,300_000,1400,false);
        assert_eq!(c.gross(1_000_000_000),1_200_000_000);
        // Pressure during the interval, not merely on its final ACK.
        c.observe_qualified(1_500_000,1_200_000,2_000_000,300_000,1400,true);
        c.observe_qualified(2_000_000,2_000_000,4_200_000,300_000,1400,false);
        c.observe_qualified(3_000_000,3_000_000,7_200_000,300_000,1400,false);
        assert_eq!(c.gross(1_000_000_000),1_200_000_000);
        // The discarded intervals still advance counters; only fresh
        // uncongested transmission overhead enters the next estimate.
        c.observe_qualified(4_000_000,4_000_000,8_600_000,300_000,1400,false);
        assert_eq!(c.gross(1_000_000_000),1_300_000_000);
    }

    #[test]
    fn queue_pressure_ends_growth_without_waiting_for_another_delivery_sample() {
        let mut a=auto();
        let now=Instant::from_millis(1000);
        a.observe(now,feedback(0,100_000_000,false,10_000_000));
        assert_eq!(a.phase,Phase::Startup);
        let growing=a.target;
        // A 5ms jitter is not the quarter-RTT queue allowance.
        a.observe_path(now,100_000,110_000,300_000,1400,305_000,0);
        assert_eq!(a.target,growing);
        a.observe_path(now,100_000,110_000,300_000,1400,500_000,0);
        assert_eq!(a.phase,Phase::Drain);
        assert!(a.target<growing);
        a.set_phase(Phase::ProbeBw(0),now,0);
        a.target=growing;
        a.observe_path(now,100_000,110_000,300_000,1400,500_000,1);
        assert_eq!(a.phase,Phase::ProbeBw(1));
        assert!(a.target<growing);
    }

    #[test]
    fn absent_or_small_rtt_change_does_not_end_startup() {
        let mut a=auto();
        let now=Instant::from_millis(1000);
        a.observe(now,feedback(0,100_000_000,false,10_000_000));
        for (baseline,rtt) in [(0,900_000),(300_000,0),(1_000,5_000),(300_000,375_000)] {
            a.observe_path(now,100_000,110_000,baseline,1400,rtt,0);
            assert_eq!(a.phase,Phase::Startup);
        }
    }

    #[test]
    fn wire_cost_no_samples_and_numeric_extremes_are_safe() {
        let mut c=WireCost::default();
        assert_eq!(c.gross(u64::MAX),u64::MAX);
        c.observe(0,0,0,0,1);
        c.observe(1_000_000,1_000_000,u64::MAX,0,1);
        assert_eq!(c.gross(u64::MAX),u64::MAX);
        c.observe(2_000_000,0,0,0,1);
        assert_eq!(c.gross(u64::MAX),u64::MAX);
    }

    #[test]
    fn smart_brutal_backwards_clock_does_not_advance_probe_cycle() {
        let mut a=auto();
        a.set_phase(Phase::ProbeBw(7),Instant::from_millis(1000),0);
        a.observe(Instant::from_millis(0),feedback(0,40_000_000,false,0));
        assert_eq!(a.phase,Phase::ProbeBw(7));
        assert_eq!(a.target,40_000_000);
        a.observe(Instant::from_millis(1299),feedback(1,40_000_000,false,0));
        assert_eq!(a.phase,Phase::ProbeBw(7));
        a.observe(Instant::from_millis(1300),feedback(2,40_000_000,false,0));
        assert_eq!(a.phase,Phase::ProbeBw(0));
    }

    #[test]
    fn smart_brutal_phase_age_handles_full_signed_clock_range() {
        let mut a=auto();
        a.set_phase(Phase::ProbeBw(7),Instant::from_micros(i64::MIN),0);
        a.observe(Instant::from_micros(i64::MAX),feedback(0,40_000_000,false,0));
        assert_eq!(a.phase,Phase::ProbeBw(0));
        assert_eq!(a.target,50_000_000);
    }

    #[test]
    fn smart_brutal_drain_floor_does_not_report_a_nonexistent_cut() {
        let mut a=auto();
        a.target=a.config.floor;
        a.recent[0]=100_000;
        a.set_phase(Phase::Drain,Instant::ZERO,0);
        a.drain_on_ack(Instant::from_millis(300),0,300_000,0);
        assert_eq!(a.target,a.config.floor);
        assert_eq!(a.phase,Phase::ProbeBw(2));
        assert_eq!((a.rises,a.cuts),(0,0));
    }

    #[test]
    fn startup_uses_delivery_model_and_exits_on_three_no_growth_rounds() {
        let mut a=auto();
        a.observe(Instant::from_millis(0),feedback(0,20_000_000,false,800_000));
        assert_eq!(a.target,57_700_000);
        a.observe(Instant::from_millis(300),feedback(1,30_000_000,false,1_500_000));
        assert_eq!(a.target,86_550_000);
        for i in 2..=5 { a.observe(Instant::from_millis((i*300) as i64),feedback(i,30_000_000,false,2_000_000)); }
        assert_eq!(a.phase,Phase::Drain);
        a.observe(Instant::from_millis(1550),feedback(6,30_000_000,false,1_000_000));
        assert_eq!(a.phase,Phase::ProbeBw(2));
        assert_eq!(a.target,30_000_000);
    }
    #[test]
    fn insufficient_app_data_does_not_replace_bandwidth_or_end_startup() {
        let mut a=auto();
        for i in 0..20 { a.observe(Instant::from_millis((i*300) as i64),feedback(i,1_000_000,true,1000)); }
        assert_eq!(a.target,24_000_000);
        a.observe(Instant::from_millis(7000),feedback(20,20_000_000,false,800_000));
        assert_eq!(a.target,57_700_000);
        for i in 21..40 { a.observe(Instant::from_millis((i*300+1000) as i64),feedback(i,1_000_000,true,1000)); }
        assert_eq!(a.phase,Phase::Startup);
        assert_eq!(a.stats()[0],20_000_000);
    }
    #[test]
    fn sparse_startup_suspends_only_gain_not_the_path_model_and_resumes_on_demand() {
        let mut a=auto();
        a.observe(Instant::ZERO,feedback(0,800_000_000,false,32_000_000));
        assert_eq!(a.target,2_308_000_000);
        a.observe(Instant::from_millis(150),feedback(1,20_000_000,true,1_000_000));
        assert_eq!(a.target,2_308_000_000,"one short gap is not sustained idle");
        a.observe(Instant::from_millis(300),feedback(2,20_000_000,true,1_000_000));
        assert_eq!(a.phase,Phase::Startup);
        assert_eq!(a.bw(),800_000_000);
        assert_eq!(a.target,800_000_000,"Do not retain startup gain during a continuously sparse RTT");
        a.observe(Instant::from_millis(600),feedback(3,30_000_000,true,1_000_000));
        assert_eq!(a.target,800_000_000);
        a.observe(Instant::from_millis(610),feedback(4,810_000_000,false,32_000_000));
        assert_eq!(a.target,2_336_850_000);
        assert_eq!(a.phase,Phase::Startup);
    }
    #[test]
    fn sparse_startup_gain_suspension_preserves_initial_budget() {
        let mut a=auto();
        a.observe(Instant::ZERO,feedback(0,2_000_000,false,20_000));
        a.observe(Instant::from_millis(300),feedback(1,1_000_000,true,10_000));
        assert_eq!(a.bw(),2_000_000);
        assert_eq!(a.target,24_000_000);
        assert_eq!(a.phase,Phase::Startup);
    }
    #[test]
    fn steady_probe_cycles_by_rtt_and_flight_without_a_gain_hurdle() {
        let mut a=auto();
        a.set_phase(Phase::ProbeBw(7),Instant::ZERO,0);
        a.observe(Instant::from_millis(300),feedback(0,40_000_000,false,1_500_000));
        assert_eq!(a.target,50_000_000);
        let mut lost=feedback(1,40_000_000,false,1_000_000);
        lost.lost=1;
        a.observe(Instant::from_millis(600),lost);
        assert_eq!(a.target,30_000_000);
        a.observe(Instant::from_millis(610),feedback(2,40_000_000,false,1_000_000));
        assert_eq!(a.target,40_000_000);
    }
    #[test]
    fn an_aged_out_peak_still_guides_probing_but_not_cruise() {
        let mut a = auto();
        a.set_phase(Phase::ProbeBw(2), Instant::ZERO, 0);
        a.observe(Instant::ZERO, feedback(0, 200_000_000, false, 0));
        for i in 1..=10 {
            a.observe(Instant::from_millis(i as i64), feedback(i, 80_000_000, false, 0));
        }
        assert_eq!(a.bw(), 80_000_000);
        assert_eq!(a.target, 80_000_000);
        a.set_phase(Phase::ProbeBw(7), Instant::from_millis(10), 0);
        a.observe(Instant::from_millis(310), feedback(11, 80_000_000, false, 0));
        assert_eq!(a.target, 200_000_000);
        a.observe(Instant::from_millis(610), feedback(12, 80_000_000, false, 0));
        assert_eq!(a.target, 60_000_000);
        assert_eq!(a.bw(), 80_000_000);
    }

    #[test]
    fn draining_at_a_deliberate_low_rate_does_not_sink_the_exit_bdp() {
        let mut a = auto();
        a.observe(Instant::ZERO, feedback(0, 100_000_000, false, 4_000_000));
        a.set_phase(Phase::Drain, Instant::ZERO, 1);
        for i in 1..=16 {
            a.observe(Instant::from_millis(i as i64 * 300),
                feedback(i, 1_000_000, false, 4_000_000));
        }
        assert_eq!(a.phase, Phase::Drain);
        assert_eq!(a.bw(), 100_000_000);
        a.observe(Instant::from_millis(5100), feedback(17, 1_000_000, false, 2_000_000));
        assert_eq!(a.phase, Phase::ProbeBw(2));
        assert_eq!(a.target, 100_000_000);
    }

    #[test]
    fn drain_exits_on_ack_even_if_retransmission_has_no_rate_sample() {
        let mut a = auto();
        a.observe(Instant::ZERO, feedback(0, 100_000_000, false, 4_000_000));
        a.set_phase(Phase::Drain, Instant::ZERO, 1);
        a.drain_on_ack(Instant::from_millis(300), 4_000_000, 300_000, 1);
        assert_eq!(a.phase, Phase::Drain);
        a.drain_on_ack(Instant::from_millis(600), 2_000_000, 300_000, 1);
        assert_eq!(a.phase, Phase::ProbeBw(2));
        assert_eq!(a.target, 100_000_000);
    }

    #[test]
    fn zero_rounded_delivery_rate_still_exits_drain_on_ack() {
        let mut a=auto();
        a.observe(Instant::ZERO,feedback(0,100_000_000,false,4_000_000));
        a.set_phase(Phase::Drain,Instant::ZERO,1);
        let f=feedback(1,0,false,2_000_000);
        a.observe(Instant::from_millis(9000),f);
        assert_eq!(a.phase,Phase::ProbeBw(2));
        assert_eq!(a.target,100_000_000);
        // A zero rate ACK can drain but cannot advance a periodic probe.
        a.observe(Instant::from_millis(18000),f);
        assert_eq!(a.phase,Phase::ProbeBw(2));
    }

    #[test]
    fn reordered_delivery_rtt_cannot_pin_drain_to_a_false_bdp() {
        let mut a = auto();
        let mut f = feedback(0, 430_000_000, false, 13_000_000);
        f.transport_rtt_us = 240_000;
        f.sample.rtt_us = 240_000;
        a.observe(Instant::ZERO, f);
        a.set_phase(Phase::Drain, Instant::ZERO, 1);
        let mut f = feedback(1, 149_000_000, false, 3_800_000);
        f.transport_rtt_us = 240_000;
        f.sample.rtt_us = 14_800;
        a.observe(Instant::from_millis(240), f);
        assert_eq!(a.min_rtt_us, 240_000);
        assert_eq!(a.phase, Phase::ProbeBw(2));
        assert_eq!(a.target, 430_000_000);
    }

    #[test]
    fn persisted_peak_is_a_probe_hint_not_a_delivery_sample() {
        let mut a = AutoRate::new(Config { historical_bps: 200_000_000, ..auto().config });
        a.set_phase(Phase::ProbeBw(7), Instant::ZERO, 0);
        a.observe(Instant::from_millis(300), feedback(0, 80_000_000, false, 0));
        assert_eq!(a.target, 200_000_000);
        assert_eq!(a.stats()[0..2], [80_000_000, 0]);
    }

    #[test]
    fn automatic_target_is_not_clipped_to_an_extra_ceiling() {
        let mut a=auto();
        a.observe(Instant::ZERO,feedback(0,100_000_000,false,800_000));
        assert_eq!(a.target,288_500_000);
    }
}
