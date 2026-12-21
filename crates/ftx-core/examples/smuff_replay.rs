//! E03 SMUFF-style outer-loop replay experiment (standalone; not wired into live transfers).
//!
//! This example implements a deterministic, frame-level experiment for the
//! section 07 outer controller. It models a bounded four-frame sender pool,
//! four-frame negotiated pipeline, a 150 MB/s link, simulated receiver writer
//! rates, durable checkpoints and a 250 ms controller with one-second smoothed
//! rates. It is a host-side replay model only: there is no kernel socket
//! backpressure or qdisc/netem emulation, and receiver writer telemetry is
//! explicitly simulated remote feedback.

use std::collections::VecDeque;

const FRAME_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB, matches v1 CHUNK_SIZE.
const POOL_FRAMES: u32 = 4;
const MIN_TARGET_FRAMES: u32 = 1;
const SAMPLE_INTERVAL_MS: u64 = 250;
const SMOOTH_WINDOW_MS: u64 = 1000;
const WINDOW_SLOTS: usize = (SMOOTH_WINDOW_MS / SAMPLE_INTERVAL_MS) as usize;
const HIGH_PRESSURE_BP: u32 = 7500;
const LOW_PRESSURE_BP: u32 = 2500;
const FREQUENT_IDLE_BP: u32 = 5000;
const DURABILITY_WINDOW_FRAMES: u32 = 16;
const CHECKPOINT_BYTES: u64 = DURABILITY_WINDOW_FRAMES as u64 * FRAME_BYTES; // 64 MiB
const MAX_DRAIN_MS: u64 = 5000;

fn mb_per_s_to_bytes_per_ms(rate_mb_s: u64) -> u64 {
    // 1 MB/s = 1,000 bytes/ms.
    rate_mb_s.saturating_mul(1000)
}

fn occupancy_bp(used_frames: u32, capacity_frames: u32) -> u32 {
    if capacity_frames == 0 {
        return 0;
    }
    ((used_frames as u64 * 10_000) / capacity_frames as u64) as u32
}

fn above_high_pressure(used_frames: u32, capacity_frames: u32) -> bool {
    // Strictly above 75%, in exact integer arithmetic: 3/4 is 75%, 4/4 is above.
    used_frames as u64 * 10_000 > HIGH_PRESSURE_BP as u64 * capacity_frames as u64
}

fn below_low_pressure(used_frames: u32, capacity_frames: u32) -> bool {
    // Strictly below 25%, in exact integer arithmetic: 1/4 is 25%, 0/4 is below.
    used_frames as u64 * 10_000 < LOW_PRESSURE_BP as u64 * capacity_frames as u64
}

#[derive(Debug, Clone, Copy)]
struct SlidingSum {
    values: [u64; WINDOW_SLOTS],
    index: usize,
}

impl SlidingSum {
    fn new() -> Self {
        Self {
            values: [0; WINDOW_SLOTS],
            index: 0,
        }
    }

    fn push(&mut self, value: u64) {
        self.values[self.index] = value;
        self.index = (self.index + 1) % WINDOW_SLOTS;
    }

    fn sum(&self) -> u64 {
        self.values.iter().sum()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FeedbackMode {
    /// Portable v1 policy: only sender-local measurements and existing durable ACKs.
    LocalV1,
    /// Research-only policy using simulated receiver writer feedback (v2-style).
    SimulatedRemote,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ControlAction {
    Hold,
    Reduce { from: u32, to: u32, growth_pct: u32 },
    Increase { from: u32, to: u32 },
    AwaitFeedback,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Sample {
    // Locally observable on the sender in v1.
    sender_pool_used_frames: u32,
    sender_pool_age_ms: u64,
    socket_blocked: bool,
    source_ready: bool,
    link_idle_ms: u64,
    durable_ack_bytes: u64,

    // Simulated remote feedback, available only to SimulatedRemote mode.
    remote_writer_queue_frames: Option<u32>,
    remote_writer_queue_age_ms: u64,
    remote_writer_rate_mb_s: u64,
    remote_feedback_fresh: bool,
}

struct Controller {
    feedback: FeedbackMode,
    target_frames: u32,
    credit_growth_pct: u32,
    high_streak: u32,
    prev_observation: Option<(u32, u64)>,
    ack_window: SlidingSum,
    idle_window: SlidingSum,
    last_smoothed_ack_mb_s: u64,
    last_remote_writer_rate_mb_s: Option<u64>,
}

impl Controller {
    fn new(feedback: FeedbackMode) -> Self {
        Self {
            feedback,
            target_frames: POOL_FRAMES,
            credit_growth_pct: 100,
            high_streak: 0,
            prev_observation: None,
            ack_window: SlidingSum::new(),
            idle_window: SlidingSum::new(),
            last_smoothed_ack_mb_s: 0,
            last_remote_writer_rate_mb_s: None,
        }
    }

    fn observe(&mut self, sample: &Sample) -> ControlAction {
        self.ack_window.push(sample.durable_ack_bytes);
        self.idle_window.push(sample.link_idle_ms);

        // Sum over the four 250 ms intervals in the one-second sliding window.
        self.last_smoothed_ack_mb_s = self.ack_window.sum() / 1_000_000;
        let idle_bp = (self.idle_window.sum() * 10_000 / SMOOTH_WINDOW_MS) as u32;

        self.last_remote_writer_rate_mb_s =
            if self.feedback == FeedbackMode::SimulatedRemote && sample.remote_feedback_fresh {
                Some(sample.remote_writer_rate_mb_s)
            } else {
                None
            };

        let (used_frames, queue_age_ms) = match self.feedback {
            FeedbackMode::LocalV1 => (
                sample.sender_pool_used_frames,
                sample.sender_pool_age_ms,
            ),
            FeedbackMode::SimulatedRemote => {
                if !sample.remote_feedback_fresh
                    || sample.remote_writer_queue_frames.is_none()
                {
                    // Expired feedback: stop growth and request fresh state.
                    self.high_streak = 0;
                    self.prev_observation = None;
                    return ControlAction::AwaitFeedback;
                }
                (
                    sample.remote_writer_queue_frames.unwrap_or(0),
                    sample.remote_writer_queue_age_ms,
                )
            }
        };

        let occupancy = occupancy_bp(used_frames, POOL_FRAMES);
        let increasing = self
            .prev_observation
            .map(|(prev_bp, prev_age)| {
                occupancy > prev_bp || (occupancy == prev_bp && queue_age_ms > prev_age)
            })
            .unwrap_or(false);
        let high = above_high_pressure(used_frames, POOL_FRAMES);
        if high {
            self.high_streak += 1;
        } else {
            self.high_streak = 0;
        }
        let reduce_triggered = high && self.high_streak >= 2 && increasing;
        self.prev_observation = Some((occupancy, queue_age_ms));

        if reduce_triggered {
            let from = self.target_frames;
            self.target_frames = self.target_frames.saturating_sub(1).max(MIN_TARGET_FRAMES);
            self.credit_growth_pct = (self.credit_growth_pct * 3 / 4).max(1);
            self.high_streak = 0;
            if self.target_frames < from {
                return ControlAction::Reduce {
                    from,
                    to: self.target_frames,
                    growth_pct: self.credit_growth_pct,
                };
            }
            return ControlAction::Hold;
        }

        // Low queue, frequently idle network and an actually ready source.
        // A starved source must not be mistaken for spare network capacity.
        if sample.source_ready
            && !sample.socket_blocked
            && below_low_pressure(used_frames, POOL_FRAMES)
            && idle_bp >= FREQUENT_IDLE_BP
            && self.target_frames < POOL_FRAMES
        {
            let from = self.target_frames;
            self.target_frames += 1;
            return ControlAction::Increase {
                from,
                to: self.target_frames,
            };
        }

        ControlAction::Hold
    }
}

/// Cumulative logical credit end for progress-based flow control. Credits are
/// released when the writer consumes a frame, independently of the 16-frame
/// durable metadata window. Credits are never retracted when the target
/// shrinks: only future grants shrink, and already granted frames may drain.
struct CreditLedger {
    consumed_frames: u64,
    durable_acked_frames: u64,
    granted_end_frames: u64,
}

impl CreditLedger {
    fn new() -> Self {
        Self {
            consumed_frames: 0,
            durable_acked_frames: 0,
            granted_end_frames: 0,
        }
    }

    fn on_progress(&mut self, consumed_frames: u64) {
        if consumed_frames > self.consumed_frames {
            self.consumed_frames = consumed_frames;
        }
    }

    fn on_durable_ack(&mut self, durable_acked_frames: u64) {
        if durable_acked_frames > self.durable_acked_frames {
            self.durable_acked_frames = durable_acked_frames;
        }
    }

    fn can_start(&self, frames_started: u64) -> bool {
        frames_started < self.granted_end_frames
    }

    fn grant(&mut self, target_frames: u32, growth_pct: u32) -> u64 {
        let allowed_end = self
            .consumed_frames
            .saturating_add(target_frames as u64);
        if self.granted_end_frames >= allowed_end {
            return self.granted_end_frames;
        }
        let headroom = allowed_end - self.granted_end_frames;
        let step = (headroom
            .saturating_mul(growth_pct.max(1) as u64)
            .saturating_add(99)
            / 100)
            .max(1)
            .min(headroom);
        self.granted_end_frames += step;
        self.granted_end_frames
    }
}

#[derive(Debug, Clone)]
struct Scenario {
    name: &'static str,
    duration_ms: u64,
    link_profile: Vec<(u64, u64)>,
    writer_profile: Vec<(u64, u64)>,
    starved_intervals: Vec<(u64, u64)>,
    checkpoint_bytes: u64,
}

impl Scenario {
    fn rate_at(profile: &[(u64, u64)], now_ms: u64) -> u64 {
        let mut rate = 0;
        for &(start_ms, value) in profile {
            if start_ms <= now_ms {
                rate = value;
            } else {
                break;
            }
        }
        rate
    }

    fn link_mb_s(&self, now_ms: u64) -> u64 {
        Self::rate_at(&self.link_profile, now_ms)
    }

    fn writer_mb_s(&self, now_ms: u64) -> u64 {
        Self::rate_at(&self.writer_profile, now_ms)
    }

    fn source_ready(&self, now_ms: u64) -> bool {
        !self
            .starved_intervals
            .iter()
            .any(|&(start, end)| now_ms >= start && now_ms < end)
    }

    fn last_positive_rate(profile: &[(u64, u64)]) -> u64 {
        profile
            .iter()
            .rev()
            .find(|(_, rate)| *rate > 0)
            .map(|(_, rate)| *rate)
            .unwrap_or(0)
    }
}

#[derive(Debug, Clone, Copy)]
struct SenderFrame {
    created_ms: u64,
}

/// In-transmission metadata only; the sender's physical buffer slot was
/// released when the link consumed the frame.
struct TxFrame {
    progress_bytes: u64,
}

/// Waiting entry in the receiver writer queue. Receiving/consuming this entry
/// frees its queue slot; the current write keeps only metadata.
struct WriterFrame {
    arrived_ms: u64,
}

struct WriterCurrent {
    arrived_ms: u64,
    wait_ms: u64,
}

/// Metadata retained until a durable checkpoint acknowledges the frame. It
/// deliberately holds no payload buffer.
struct UnackedFrameMeta {
    sequence: u64,
}

#[derive(Default)]
struct IntervalAccum {
    link_idle_ms: u64,
    socket_blocked_ms: u64,
    durable_ack_bytes: u64,
    writer_bytes: u64,
    source_ready_ms: u64,
}

impl IntervalAccum {
    fn reset(&mut self) {
        *self = Self::default();
    }
}

struct ReplayState {
    ledger: CreditLedger,
    target_frames: u32,
    growth_pct: u32,
    sender_queue: VecDeque<SenderFrame>,
    tx: Option<TxFrame>,
    writer_queue: VecDeque<WriterFrame>,
    writer_current: Option<WriterCurrent>,
    writer_progress_bytes: u64,
    frames_started: u64,
    frames_consumed: u64,
    frames_written: u64,
    since_checkpoint_bytes: u64,
    durable_frames: u64,
    checkpoint_count: u64,
    checkpoint_marks: Vec<u64>,
    unacked_metadata: VecDeque<UnackedFrameMeta>,
    writer_wait_ms: Vec<u64>,
    writer_sojourn_ms: Vec<u64>,
    sender_wait_ms: Vec<u64>,
    max_writer_queue_frames: usize,
    max_sender_pool_frames: usize,
    max_unacked_metadata_frames: usize,
}

impl ReplayState {
    fn new(target_frames: u32, growth_pct: u32) -> Self {
        let mut ledger = CreditLedger::new();
        ledger.grant(target_frames, growth_pct);
        Self {
            ledger,
            target_frames,
            growth_pct,
            sender_queue: VecDeque::new(),
            tx: None,
            writer_queue: VecDeque::new(),
            writer_current: None,
            writer_progress_bytes: 0,
            frames_started: 0,
            frames_consumed: 0,
            frames_written: 0,
            since_checkpoint_bytes: 0,
            durable_frames: 0,
            checkpoint_count: 0,
            checkpoint_marks: Vec::new(),
            unacked_metadata: VecDeque::new(),
            writer_wait_ms: Vec::new(),
            writer_sojourn_ms: Vec::new(),
            sender_wait_ms: Vec::new(),
            max_writer_queue_frames: 0,
            max_sender_pool_frames: 0,
            max_unacked_metadata_frames: 0,
        }
    }

    fn sender_pool_used(&self) -> usize {
        // Only queued read-ahead frames own physical pool slots. A frame being
        // transmitted has released its slot; its metadata is still retained.
        self.sender_queue.len()
    }

    fn sample(&self, now_ms: u64, scenario: &Scenario, interval: &IntervalAccum) -> Sample {
        let oldest_sender_created = self
            .sender_queue
            .iter()
            .map(|frame| frame.created_ms)
            .min();
        let sender_pool_age_ms = oldest_sender_created
            .map(|created| now_ms.saturating_sub(created))
            .unwrap_or(0);
        let writer_queue_age_ms = self
            .writer_queue
            .front()
            .map(|frame| now_ms.saturating_sub(frame.arrived_ms))
            .unwrap_or(0);
        let writer_rate_mb_s = interval.writer_bytes * 1000
            / (SAMPLE_INTERVAL_MS * 1_000_000);

        Sample {
            sender_pool_used_frames: self.sender_pool_used() as u32,
            sender_pool_age_ms,
            // A starvation anywhere in the sample interval prevents a bogus
            // low-queue/network-idle increase.
            source_ready: interval.source_ready_ms == SAMPLE_INTERVAL_MS
                && scenario.source_ready(now_ms),
            socket_blocked: interval.socket_blocked_ms >= SAMPLE_INTERVAL_MS / 2,
            link_idle_ms: interval.link_idle_ms,
            durable_ack_bytes: interval.durable_ack_bytes,
            remote_writer_queue_frames: Some(self.writer_queue.len() as u32),
            remote_writer_queue_age_ms: writer_queue_age_ms,
            remote_writer_rate_mb_s: writer_rate_mb_s,
            remote_feedback_fresh: true,
        }
    }

    fn tick(
        &mut self,
        now_ms: u64,
        link_mb_s: u64,
        writer_mb_s: u64,
        source_ready: bool,
        scenario: &Scenario,
        interval: &mut IntervalAccum,
    ) {
        if source_ready {
            interval.source_ready_ms += 1;
        }

        // Source fills read-ahead up to the current adaptive target, bounded
        // by the four physical sender buffer slots.
        if source_ready
            && self.sender_pool_used() < POOL_FRAMES as usize
            && self.sender_pool_used() < self.target_frames as usize
        {
            self.sender_queue.push_back(SenderFrame { created_ms: now_ms });
        }

        // Link transmit in metadata only once the frame is consumed.
        let mut link_remaining = mb_per_s_to_bytes_per_ms(link_mb_s);
        let link_budget = link_remaining;
        while link_remaining > 0 {
            if self.tx.is_none() {
                if !self.ledger.can_start(self.frames_started)
                    || self.unacked_metadata.len() >= DURABILITY_WINDOW_FRAMES as usize
                {
                    break;
                }
                let Some(frame) = self.sender_queue.pop_front() else {
                    break;
                };
                self.frames_started += 1;
                self.unacked_metadata.push_back(UnackedFrameMeta {
                    sequence: self.frames_started - 1,
                });
                self.sender_wait_ms
                    .push(now_ms.saturating_sub(frame.created_ms));
                self.tx = Some(TxFrame { progress_bytes: 0 });
            }
            let tx = self.tx.as_mut().expect("tx frame");
            let need = FRAME_BYTES.saturating_sub(tx.progress_bytes);
            if need > 0 {
                let take = need.min(link_remaining);
                tx.progress_bytes += take;
                link_remaining -= take;
            }
            if tx.progress_bytes == FRAME_BYTES {
                if self.writer_queue.len() < POOL_FRAMES as usize {
                    self.tx.take();
                    self.writer_queue.push_back(WriterFrame {
                        arrived_ms: now_ms,
                    });
                } else {
                    // Receiver writer queue is full: socket backpressure.
                    interval.socket_blocked_ms += 1;
                    break;
                }
            }
        }
        if link_budget.saturating_sub(link_remaining) == 0 {
            interval.link_idle_ms += 1;
        }

        // Simulated receiver writer. Consuming the next queued frame releases
        // its queue slot immediately; the in-service write keeps only metadata.
        let mut writer_remaining = mb_per_s_to_bytes_per_ms(writer_mb_s);
        while writer_remaining > 0 {
            if self.writer_current.is_none() {
                let Some(next) = self.writer_queue.pop_front() else {
                    break;
                };
                self.writer_current = Some(WriterCurrent {
                    arrived_ms: next.arrived_ms,
                    wait_ms: now_ms.saturating_sub(next.arrived_ms),
                });
                self.frames_consumed += 1;
                self.ledger.on_progress(self.frames_consumed);
                self.writer_progress_bytes = 0;
            }
            let need = FRAME_BYTES - self.writer_progress_bytes;
            let take = need.min(writer_remaining);
            self.writer_progress_bytes += take;
            writer_remaining -= take;
            interval.writer_bytes += take;
            if self.writer_progress_bytes == FRAME_BYTES {
                let done = self.writer_current.take().expect("completed write");
                self.writer_wait_ms.push(done.wait_ms);
                self.writer_sojourn_ms
                    .push(now_ms.saturating_sub(done.arrived_ms));
                self.writer_progress_bytes = 0;
                self.frames_written += 1;
                self.since_checkpoint_bytes += FRAME_BYTES;
            }
        }

        // Real v1 checkpoint cadence: only after 64 MiB (16 frames) have been
        // written. No clamped threshold and no ACK on a transient empty queue.
        if self.since_checkpoint_bytes >= scenario.checkpoint_bytes {
            self.commit_durable(interval);
        }
        // Flow-control credits track writer consumption and adaptive target;
        // durable metadata remains independent until the 64 MiB checkpoint.
        // Future logical credit growth is paced by growth_pct, never retracted.
        self.ledger
            .grant(self.target_frames, self.growth_pct);

        self.max_writer_queue_frames = self.max_writer_queue_frames.max(self.writer_queue.len());
        self.max_sender_pool_frames = self.max_sender_pool_frames.max(self.sender_pool_used());
        self.max_unacked_metadata_frames = self
            .max_unacked_metadata_frames
            .max(self.unacked_metadata.len());
    }

    fn has_unfinished_frames(&self) -> bool {
        !self.sender_queue.is_empty()
            || self.tx.is_some()
            || self.writer_current.is_some()
            || !self.writer_queue.is_empty()
    }

    fn commit_durable(&mut self, interval: &mut IntervalAccum) {
        self.durable_frames = self.frames_written;
        let newly_durable = self
            .durable_frames
            .saturating_sub(self.ledger.durable_acked_frames);
        interval.durable_ack_bytes += newly_durable.saturating_mul(FRAME_BYTES);
        while self
            .unacked_metadata
            .front()
            .map(|meta| meta.sequence < self.durable_frames)
            .unwrap_or(false)
        {
            self.unacked_metadata.pop_front();
        }
        self.ledger.on_durable_ack(self.durable_frames);
        self.ledger
            .grant(self.target_frames, self.growth_pct);
        self.since_checkpoint_bytes = 0;
        self.checkpoint_count += 1;
        self.checkpoint_marks.push(self.durable_frames);
    }

    fn final_flush_when_input_done(&mut self, interval: &mut IntervalAccum) {
        if self.since_checkpoint_bytes > 0 {
            self.commit_durable(interval);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Policy {
    Fixed { target_frames: u32 },
    Adaptive(FeedbackMode),
}

impl Policy {
    fn label(self) -> &'static str {
        match self {
            Policy::Fixed { .. } => "fixed4",
            Policy::Adaptive(FeedbackMode::LocalV1) => "adaptive_local_v1",
            Policy::Adaptive(FeedbackMode::SimulatedRemote) => "adaptive_remote_sim",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Metrics {
    scenario: &'static str,
    policy: &'static str,
    goodput_x100_mb_s: u64,
    elapsed_ms: u64,
    writer_wait_p50_ms: u64,
    writer_wait_p95_ms: u64,
    writer_wait_max_ms: u64,
    writer_sojourn_p95_ms: u64,
    sender_wait_p95_ms: u64,
    max_writer_queue_frames: usize,
    max_sender_pool_frames: usize,
    max_unacked_metadata_frames: usize,
    frames_written: u64,
    durable_frames: u64,
    checkpoints: u64,
    checkpoint_marks: Vec<u64>,
    high_actions: u32,
    low_actions: u32,
    final_target_frames: u32,
    final_growth_pct: u32,
    last_sim_writer_rate_mb_s: u64,
}

fn percentile(values: &mut [u64], percent: usize) -> u64 {
    if values.is_empty() {
        return 0;
    }
    values.sort_unstable();
    let rank = (values.len() * percent).div_ceil(100).max(1);
    values[rank - 1]
}

fn simulate(scenario: &Scenario, policy: Policy) -> Metrics {
    let (mut controller, fixed_target) = match policy {
        Policy::Fixed { target_frames } => (
            None,
            target_frames.clamp(MIN_TARGET_FRAMES, POOL_FRAMES),
        ),
        Policy::Adaptive(mode) => (Some(Controller::new(mode)), POOL_FRAMES),
    };
    let mut state = ReplayState::new(fixed_target, 100);
    let mut interval = IntervalAccum::default();
    let mut high_actions = 0;
    let mut low_actions = 0;
    let mut last_sim_writer_rate_mb_s = 0;

    for now_ms in 0..scenario.duration_ms {
        if now_ms > 0 && now_ms % SAMPLE_INTERVAL_MS == 0 {
            let sample = state.sample(now_ms, scenario, &interval);
            last_sim_writer_rate_mb_s = sample.remote_writer_rate_mb_s;
            if let Some(controller) = controller.as_mut() {
                match controller.observe(&sample) {
                    ControlAction::Reduce { .. } => high_actions += 1,
                    ControlAction::Increase { .. } => low_actions += 1,
                    ControlAction::Hold | ControlAction::AwaitFeedback => {}
                }
                state.target_frames = controller.target_frames;
                state.growth_pct = controller.credit_growth_pct;
                // Adaptive target controls physical read-ahead and the
                // progress-based flow window; durability metadata stays 16 frames.
                state
                    .ledger
                    .grant(state.target_frames, state.growth_pct);
            }
            interval.reset();
        }
        state.tick(
            now_ms,
            scenario.link_mb_s(now_ms),
            scenario.writer_mb_s(now_ms),
            scenario.source_ready(now_ms),
            scenario,
            &mut interval,
        );
    }

    // Finish frames already admitted during the active window. The source is
    // off during drain; drain time is included in the goodput denominator.
    let link_nominal = Scenario::last_positive_rate(&scenario.link_profile);
    let writer_nominal = Scenario::last_positive_rate(&scenario.writer_profile);
    let mut drain_ms = 0;
    while drain_ms < MAX_DRAIN_MS && state.has_unfinished_frames() {
        let now_ms = scenario.duration_ms + drain_ms;
        state.tick(
            now_ms,
            link_nominal,
            writer_nominal,
            false,
            scenario,
            &mut interval,
        );
        drain_ms += 1;
    }
    if !state.has_unfinished_frames() {
        // Final partial durability flush once input is done and all admitted
        // frames have been written. Intermediate flushes stay at 64 MiB.
        state.final_flush_when_input_done(&mut interval);
    }

    let elapsed_ms = scenario.duration_ms.saturating_add(drain_ms);
    let delivered_bytes = state.frames_written.saturating_mul(FRAME_BYTES);
    let goodput_x100_mb_s = delivered_bytes
        .saturating_mul(100)
        / (elapsed_ms.max(1) * 1000);

    let writer_wait_p50_ms = percentile(&mut state.writer_wait_ms, 50);
    let writer_wait_p95_ms = percentile(&mut state.writer_wait_ms, 95);
    let writer_wait_max_ms = state.writer_wait_ms.iter().copied().max().unwrap_or(0);
    let writer_sojourn_p95_ms = percentile(&mut state.writer_sojourn_ms, 95);
    let sender_wait_p95_ms = percentile(&mut state.sender_wait_ms, 95);

    Metrics {
        scenario: scenario.name,
        policy: policy.label(),
        goodput_x100_mb_s,
        elapsed_ms,
        writer_wait_p50_ms,
        writer_wait_p95_ms,
        writer_wait_max_ms,
        writer_sojourn_p95_ms,
        sender_wait_p95_ms,
        max_writer_queue_frames: state.max_writer_queue_frames,
        max_sender_pool_frames: state.max_sender_pool_frames,
        max_unacked_metadata_frames: state.max_unacked_metadata_frames,
        frames_written: state.frames_written,
        durable_frames: state.durable_frames,
        checkpoints: state.checkpoint_count,
        checkpoint_marks: state.checkpoint_marks,
        high_actions,
        low_actions,
        final_target_frames: state.target_frames,
        final_growth_pct: state.growth_pct,
        last_sim_writer_rate_mb_s,
    }
}

fn base_scenario(
    name: &'static str,
    duration_ms: u64,
    link_profile: Vec<(u64, u64)>,
    writer_profile: Vec<(u64, u64)>,
    starved_intervals: Vec<(u64, u64)>,
) -> Scenario {
    Scenario {
        name,
        duration_ms,
        link_profile,
        writer_profile,
        starved_intervals,
        checkpoint_bytes: CHECKPOINT_BYTES,
    }
}

fn scenarios() -> Vec<Scenario> {
    vec![
        base_scenario(
            "link150_writer180",
            20_000,
            vec![(0, 150)],
            vec![(0, 180)],
            vec![],
        ),
        base_scenario(
            "link150_writer110_to_180",
            20_000,
            vec![(0, 150)],
            vec![(0, 110), (10_000, 180)],
            vec![],
        ),
        base_scenario(
            "stalls",
            20_000,
            vec![(0, 150), (5_000, 0), (6_000, 150)],
            vec![(0, 160), (12_000, 0), (13_000, 160)],
            vec![],
        ),
        base_scenario(
            "source_starvation",
            20_000,
            vec![(0, 150)],
            vec![(0, 180)],
            vec![(6_000, 8_000), (13_000, 14_000)],
        ),
    ]
}

fn format_goodput(goodput_x100: u64) -> String {
    format!("{}.{:02}", goodput_x100 / 100, goodput_x100 % 100)
}

fn print_report() {
    println!("E03 SMUFF-style outer controller replay (experimental, standalone; no live wiring)");
    println!(
        "Model: 4 MiB frames, {}-frame physical sender buffers, {}-frame/{}-MiB durability window, real checkpoints every {} frames + final flush.",
        POOL_FRAMES,
        DURABILITY_WINDOW_FRAMES,
        CHECKPOINT_BYTES / (1024 * 1024),
        DURABILITY_WINDOW_FRAMES
    );
    println!(
        "Controller: {} ms samples, {} ms smoothed rates; goodput denominator includes active + drain elapsed time.",
        SAMPLE_INTERVAL_MS, SMOOTH_WINDOW_MS
    );
    println!();
    println!(
        "{:<28} {:<22} {:>9} {:>7} {:>7} {:>7} {:>7} {:>7} {:>7} {:>7} {:>7} {:>6} {:>7} {:>7}",
        "scenario",
        "policy",
        "goodput",
        "elap",
        "wq_p50",
        "wq_p95",
        "wq_max",
        "soj_p95",
        "wq_peak",
        "pool_pk",
        "meta_pk",
        "ckpts",
        "target",
        "red/up"
    );
    let policies = [
        Policy::Fixed { target_frames: POOL_FRAMES },
        Policy::Adaptive(FeedbackMode::LocalV1),
        Policy::Adaptive(FeedbackMode::SimulatedRemote),
    ];
    for scenario in scenarios() {
        for policy in policies {
            let metrics = simulate(&scenario, policy);
            println!(
                "{:<28} {:<22} {:>9} {:>7} {:>7} {:>7} {:>7} {:>7} {:>7} {:>7} {:>7} {:>6} {:>7} {:>7}",
                metrics.scenario,
                metrics.policy,
                format_goodput(metrics.goodput_x100_mb_s),
                metrics.elapsed_ms,
                metrics.writer_wait_p50_ms,
                metrics.writer_wait_p95_ms,
                metrics.writer_wait_max_ms,
                metrics.writer_sojourn_p95_ms,
                metrics.max_writer_queue_frames,
                metrics.max_sender_pool_frames,
                metrics.max_unacked_metadata_frames,
                metrics.checkpoints,
                format!("{}/{}", metrics.final_target_frames, metrics.final_growth_pct),
                format!("{}/{}", metrics.high_actions, metrics.low_actions),
            );
        }
    }
    println!();
    println!("Units: goodput MB/s decimal (written bytes / active+drain seconds); elapsed ms; latency ms.");
    println!("(wq = receiver writer-queue wait before consumption; soj = arrival to write complete).");
    println!("Pool/queue slots are released on consumption; metadata for written frames stays");
    println!("unacknowledged until a 64 MiB durable checkpoint or the final input-done flush.");
    println!("Provenance:");
    println!("  Locally observable on sender/v1: source readiness/starvation, bounded sender-pool");
    println!("  occupancy and age, socket-blocked samples, link idle time, bytes sent, existing durable");
    println!("  ACK progress (250 ms samples, 1 s sliding rate). adaptive_local_v1 uses only these.");
    println!("  Simulated remote feedback (lab only; would need negotiated v2 exchange): receiver");
    println!("  writer queue occupancy/age and writer rate. adaptive_remote_sim is the only policy");
    println!("  that reads those fields; fixed4 ignores all feedback and uses a fixed 4-frame target.");
    println!("  No qdisc: this is a deterministic frame-level host replay, not Linux tc/netem, a");
    println!("  kernel socket buffer, or a packet-level transport simulation. No live code changed.");
    println!("  v1 durability: checkpoints are never clamped to queue size and never fire just because");
    println!("  a transient writer queue is empty; a partial remainder is flushed only when input is done.");
}

fn main() {
    print_report();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh_sample() -> Sample {
        Sample {
            sender_pool_used_frames: 0,
            sender_pool_age_ms: 0,
            socket_blocked: false,
            source_ready: true,
            link_idle_ms: 250,
            durable_ack_bytes: 0,
            remote_writer_queue_frames: Some(0),
            remote_writer_queue_age_ms: 0,
            remote_writer_rate_mb_s: 180,
            remote_feedback_fresh: true,
        }
    }

    #[test]
    fn integer_occupancy_is_exact_for_four_frames() {
        assert_eq!(occupancy_bp(0, 4), 0);
        assert_eq!(occupancy_bp(1, 4), 2500);
        assert_eq!(occupancy_bp(2, 4), 5000);
        assert_eq!(occupancy_bp(3, 4), 7500);
        assert_eq!(occupancy_bp(4, 4), 10000);
        assert!(!above_high_pressure(3, 4)); // exactly 75%, not above
        assert!(above_high_pressure(4, 4));
        assert!(below_low_pressure(0, 4));
        assert!(!below_low_pressure(1, 4)); // exactly 25%, not below
    }

    #[test]
    fn sliding_window_is_one_second_of_250ms_samples() {
        assert_eq!(WINDOW_SLOTS, 4);
        let mut window = SlidingSum::new();
        for value in [1, 2, 3, 4] {
            window.push(value);
        }
        assert_eq!(window.sum(), 10);
        window.push(10);
        assert_eq!(window.sum(), 19); // 2 + 3 + 4 + 10

        let mut controller = Controller::new(FeedbackMode::LocalV1);
        for _ in 0..4 {
            let mut sample = fresh_sample();
            sample.durable_ack_bytes = 1_000_000; // 1 MB per 250 ms = 4 MB/s
            sample.link_idle_ms = 0;
            let _ = controller.observe(&sample);
        }
        assert_eq!(controller.last_smoothed_ack_mb_s, 4);
    }

    #[test]
    fn controller_reduces_after_two_increasing_high_samples() {
        let mut controller = Controller::new(FeedbackMode::SimulatedRemote);
        let mut sample = fresh_sample();
        sample.remote_writer_queue_frames = Some(4);
        sample.remote_writer_queue_age_ms = 100;
        sample.link_idle_ms = 0;
        assert_eq!(controller.observe(&sample), ControlAction::Hold);
        assert_eq!(controller.target_frames, 4);
        assert_eq!(controller.credit_growth_pct, 100);

        sample.remote_writer_queue_age_ms = 150;
        assert_eq!(
            controller.observe(&sample),
            ControlAction::Reduce {
                from: 4,
                to: 3,
                growth_pct: 75
            }
        );
        assert_eq!(controller.target_frames, 3);
        assert_eq!(controller.credit_growth_pct, 75);

        // 3/4 is exactly 75%, so it is not above the high threshold.
        sample.remote_writer_queue_frames = Some(3);
        sample.remote_writer_queue_age_ms = 200;
        assert_eq!(controller.observe(&sample), ControlAction::Hold);
        assert_eq!(controller.target_frames, 3);
        sample.remote_writer_queue_age_ms = 260;
        assert_eq!(controller.observe(&sample), ControlAction::Hold);
        assert_eq!(controller.target_frames, 3);
    }

    #[test]
    fn controller_increases_one_frame_per_interval_but_not_when_starved() {
        let mut controller = Controller::new(FeedbackMode::LocalV1);
        controller.target_frames = 1;
        let mut sample = fresh_sample();
        sample.link_idle_ms = 250; // each sample contributes 250 ms idle

        // One sample is only 250 ms of a one-second window: not yet "frequent".
        assert_eq!(controller.observe(&sample), ControlAction::Hold);
        assert_eq!(controller.target_frames, 1);
        assert_eq!(
            controller.observe(&sample),
            ControlAction::Increase { from: 1, to: 2 }
        );
        assert_eq!(controller.target_frames, 2);

        // Starvation blocks growth even with an empty queue and an idle link.
        sample.source_ready = false;
        assert_eq!(controller.observe(&sample), ControlAction::Hold);
        assert_eq!(controller.target_frames, 2);

        sample.source_ready = true;
        assert_eq!(
            controller.observe(&sample),
            ControlAction::Increase { from: 2, to: 3 }
        );
        assert_eq!(
            controller.observe(&sample),
            ControlAction::Increase { from: 3, to: 4 }
        );
        assert_eq!(controller.observe(&sample), ControlAction::Hold);
        assert_eq!(controller.target_frames, 4);
    }

    #[test]
    fn expired_remote_feedback_stops_growth() {
        let mut controller = Controller::new(FeedbackMode::SimulatedRemote);
        controller.target_frames = 2;
        controller.credit_growth_pct = 75;
        let mut sample = fresh_sample();
        sample.remote_feedback_fresh = false;
        sample.remote_writer_queue_frames = None;
        assert_eq!(controller.observe(&sample), ControlAction::AwaitFeedback);
        assert_eq!(controller.target_frames, 2);
        assert_eq!(controller.credit_growth_pct, 75);
    }

    #[test]
    fn credits_are_never_retracted_and_growth_is_paced() {
        // Physical flow window shrinks, but old grants drain first.
        let mut flow = CreditLedger::new();
        assert_eq!(flow.grant(4, 100), 4);
        assert_eq!(flow.grant(1, 75), 4);
        assert!(flow.can_start(3));
        assert!(!flow.can_start(4));
        flow.on_progress(1);
        assert_eq!(flow.grant(1, 75), 4);
        flow.on_progress(3);
        assert_eq!(flow.grant(1, 75), 4);
        flow.on_progress(4);
        assert_eq!(flow.grant(1, 75), 5);

        // A 16-frame window paces future grants by 25% steps.
        let mut ledger = CreditLedger::new();
        assert_eq!(ledger.grant(DURABILITY_WINDOW_FRAMES, 100), 16);
        assert_eq!(ledger.grant(DURABILITY_WINDOW_FRAMES, 75), 16);
        assert!(ledger.can_start(15));
        assert!(!ledger.can_start(16));
        assert_eq!(ledger.grant(DURABILITY_WINDOW_FRAMES, 25), 16);
        assert_eq!(ledger.grant(DURABILITY_WINDOW_FRAMES, 1), 16);

        ledger.on_progress(16);
        assert_eq!(ledger.grant(DURABILITY_WINDOW_FRAMES, 75), 28);
        assert_eq!(ledger.grant(DURABILITY_WINDOW_FRAMES, 75), 31);
        assert_eq!(ledger.grant(DURABILITY_WINDOW_FRAMES, 75), 32);
        assert_eq!(ledger.grant(DURABILITY_WINDOW_FRAMES, 75), 32);

        let mut previous = 32;
        for (progress, growth) in [(32, 50), (48, 25), (64, 100), (64, 1)] {
            ledger.on_progress(progress);
            let granted = ledger.grant(DURABILITY_WINDOW_FRAMES, growth);
            assert!(granted >= previous);
            previous = granted;
        }
    }

    #[test]
    fn v1_checkpoint_cadence_is_64mib_with_final_flush() {
        assert_eq!(DURABILITY_WINDOW_FRAMES, 16);
        assert_eq!(CHECKPOINT_BYTES, 64 * 1024 * 1024);
        assert_eq!(CHECKPOINT_BYTES, 16 * FRAME_BYTES);
        assert!(CHECKPOINT_BYTES > POOL_FRAMES as u64 * FRAME_BYTES);

        let scenario = base_scenario(
            "checkpoint_cadence",
            4_000,
            vec![(0, 150)],
            vec![(0, 110)],
            vec![],
        );
        let policies = [
            Policy::Fixed { target_frames: 4 },
            Policy::Adaptive(FeedbackMode::LocalV1),
            Policy::Adaptive(FeedbackMode::SimulatedRemote),
        ];
        for policy in policies {
            let metrics = simulate(&scenario, policy);
            assert!(metrics.frames_written > 16);
            assert_eq!(metrics.durable_frames, metrics.frames_written);
            assert_eq!(
                metrics.checkpoint_marks.last().copied(),
                Some(metrics.frames_written)
            );
            let expected_checkpoints = (metrics.frames_written + 15) / 16;
            assert_eq!(metrics.checkpoints, expected_checkpoints);
            assert_eq!(metrics.checkpoint_marks.len() as u64, expected_checkpoints);
            let remainder = metrics.frames_written % 16;
            let full_marks = if remainder == 0 {
                metrics.checkpoint_marks.len()
            } else {
                metrics.checkpoint_marks.len() - 1
            };
            for pair in metrics.checkpoint_marks[..full_marks].windows(2) {
                assert_eq!(
                    pair[1] - pair[0],
                    16,
                    "every non-final checkpoint must be exactly 64 MiB"
                );
            }
            let last_delta = match metrics.checkpoint_marks.as_slice() {
                [only] => *only,
                marks => marks[marks.len() - 1] - marks[marks.len() - 2],
            };
            if remainder == 0 {
                assert_eq!(last_delta, 16);
            } else {
                assert_eq!(last_delta, remainder, "only the final flush is partial");
            }
            if full_marks > 0 {
                assert_eq!(metrics.checkpoint_marks[full_marks - 1] % 16, 0);
            }
            assert!(metrics.max_unacked_metadata_frames <= DURABILITY_WINDOW_FRAMES as usize);
            assert!(metrics.max_sender_pool_frames <= POOL_FRAMES as usize);
            assert!(metrics.max_writer_queue_frames <= POOL_FRAMES as usize);
        }
    }

    #[test]
    fn goodput_includes_drain_and_never_exceeds_link_rate() {
        for scenario in scenarios() {
            let link_ceiling = scenario
                .link_profile
                .iter()
                .map(|(_, rate)| *rate)
                .max()
                .unwrap_or(0)
                * 100;
            for policy in [
                Policy::Fixed { target_frames: 4 },
                Policy::Adaptive(FeedbackMode::LocalV1),
                Policy::Adaptive(FeedbackMode::SimulatedRemote),
            ] {
                let metrics = simulate(&scenario, policy);
                assert!(
                    metrics.goodput_x100_mb_s <= link_ceiling,
                    "{} {:?}: {} > {}",
                    scenario.name,
                    policy,
                    metrics.goodput_x100_mb_s,
                    link_ceiling
                );
                let delivered_bytes = metrics.frames_written * FRAME_BYTES;
                let recomputed =
                    delivered_bytes * 100 / (metrics.elapsed_ms * 1000);
                assert_eq!(metrics.goodput_x100_mb_s, recomputed);
                assert!(metrics.elapsed_ms >= scenario.duration_ms);
            }
        }

        let scenario = base_scenario(
            "drain_denominator",
            2_000,
            vec![(0, 150)],
            vec![(0, 110)],
            vec![],
        );
        let metrics = simulate(&scenario, Policy::Fixed { target_frames: 4 });
        assert!(metrics.elapsed_ms > scenario.duration_ms, "drain must take time");
        assert!(metrics.goodput_x100_mb_s <= 15_000);
        assert!(metrics.goodput_x100_mb_s > 0);
    }

    #[test]
    fn replay_is_reproducible_bounded_and_local_adaptive_helps_writer_step() {
        let scenario = scenarios()
            .into_iter()
            .find(|scenario| scenario.name == "link150_writer110_to_180")
            .unwrap();
        let a = simulate(&scenario, Policy::Fixed { target_frames: 4 });
        let b = simulate(&scenario, Policy::Fixed { target_frames: 4 });
        assert_eq!(a, b, "fixed deterministic replay");
        let adaptive_remote = simulate(
            &scenario,
            Policy::Adaptive(FeedbackMode::SimulatedRemote),
        );
        let adaptive_local = simulate(&scenario, Policy::Adaptive(FeedbackMode::LocalV1));

        for metrics in [&a, &adaptive_remote, &adaptive_local] {
            assert!(metrics.max_sender_pool_frames <= POOL_FRAMES as usize);
            assert!(metrics.max_writer_queue_frames <= POOL_FRAMES as usize);
            assert!(metrics.max_unacked_metadata_frames <= DURABILITY_WINDOW_FRAMES as usize);
            assert_eq!(metrics.frames_written, metrics.durable_frames);
            assert!(metrics.goodput_x100_mb_s > 0);
            assert!(metrics.goodput_x100_mb_s <= 15_000);
        }
        assert_eq!(a.final_target_frames, 4);

        assert!(adaptive_local.high_actions > 0);
        assert!(adaptive_local.final_target_frames < 4);
        assert!(adaptive_local.final_growth_pct < 100);
        assert!(adaptive_local.goodput_x100_mb_s * 100 >= a.goodput_x100_mb_s * 96);
        assert!(adaptive_remote.last_sim_writer_rate_mb_s > 0);

        let stalls = scenarios()
            .into_iter()
            .find(|scenario| scenario.name == "stalls")
            .unwrap();
        let fixed_stalls = simulate(&stalls, Policy::Fixed { target_frames: 4 });
        let remote_stalls = simulate(
            &stalls,
            Policy::Adaptive(FeedbackMode::SimulatedRemote),
        );
        assert_eq!(fixed_stalls.final_target_frames, 4);
        assert!(remote_stalls.high_actions > 0);
        assert!(remote_stalls.low_actions > 0);
        assert!(remote_stalls.final_growth_pct < 100);
        assert!(remote_stalls.goodput_x100_mb_s <= 15_000);
        assert!(
            remote_stalls.goodput_x100_mb_s * 100 >= fixed_stalls.goodput_x100_mb_s * 96
        );

        // Source starvation must never trigger a target increase.
        let starvation = scenarios()
            .into_iter()
            .find(|scenario| scenario.name == "source_starvation")
            .unwrap();
        for mode in [FeedbackMode::LocalV1, FeedbackMode::SimulatedRemote] {
            let starved = simulate(&starvation, Policy::Adaptive(mode));
            assert_eq!(starved.low_actions, 0, "{mode:?} increased while starved");
        }
    }

    #[test]
    fn all_scenarios_respect_bounds_ceiling_and_metadata_window() {
        for scenario in scenarios() {
            let fixed = simulate(&scenario, Policy::Fixed { target_frames: 4 });
            assert!(fixed.frames_written > 0, "{}", scenario.name);
            assert_eq!(fixed.frames_written, fixed.durable_frames);
            assert!(fixed.max_sender_pool_frames <= POOL_FRAMES as usize);
            assert!(fixed.max_writer_queue_frames <= POOL_FRAMES as usize);
            assert!(fixed.max_unacked_metadata_frames <= DURABILITY_WINDOW_FRAMES as usize);
            assert!(fixed.goodput_x100_mb_s <= 15_000);
            for mode in [FeedbackMode::LocalV1, FeedbackMode::SimulatedRemote] {
                let adaptive = simulate(&scenario, Policy::Adaptive(mode));
                assert!(adaptive.frames_written > 0, "{} {:?}", scenario.name, mode);
                assert_eq!(adaptive.frames_written, adaptive.durable_frames);
                assert!(adaptive.max_sender_pool_frames <= POOL_FRAMES as usize);
                assert!(adaptive.max_writer_queue_frames <= POOL_FRAMES as usize);
                assert!(
                    adaptive.max_unacked_metadata_frames <= DURABILITY_WINDOW_FRAMES as usize
                );
                assert!(adaptive.goodput_x100_mb_s <= 15_000);
            }
        }
    }
}
