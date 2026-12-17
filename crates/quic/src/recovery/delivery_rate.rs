use super::sent::SentPacket;
use crate::{
    congestion::DeliveryRateSample,
    time::{self, Nanos},
};

#[derive(Clone, Copy, Debug)]
pub(crate) struct DeliverySnapshot {
    delivered: u64,
    delivered_at: Nanos,
    first_sent_at: Nanos,
    is_application_limited: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct DeliveryRateSampler {
    delivered: u64,
    delivered_at: Nanos,
    first_sent_at: Nanos,
    application_limited_until: u64,
}

impl DeliveryRateSampler {
    pub(crate) fn on_send(
        &mut self,
        now: Nanos,
        in_flight: u64,
        size: usize,
        is_application_limited: bool,
    ) -> DeliverySnapshot {
        if in_flight == 0 {
            self.first_sent_at = now;
            self.delivered_at = now;
        }
        if is_application_limited {
            self.application_limited_until = self
                .delivered
                .saturating_add(in_flight)
                .saturating_add(size as u64);
        }
        DeliverySnapshot {
            delivered: self.delivered,
            delivered_at: self.delivered_at,
            first_sent_at: self.first_sent_at,
            is_application_limited: self.application_limited_until > 0,
        }
    }

    pub(crate) fn on_ack(
        &mut self,
        packets: &[SentPacket],
        now: Nanos,
    ) -> Option<DeliveryRateSample> {
        let mut newest: Option<(Nanos, DeliverySnapshot)> = None;
        for packet in packets
            .iter()
            .filter(|packet| packet.counts_toward_congestion)
        {
            self.delivered = self.delivered.saturating_add(packet.size as u64);
            let Some(snapshot) = packet.delivery_snapshot else {
                continue;
            };
            if newest.is_none_or(|(_, newest)| snapshot.delivered >= newest.delivered) {
                newest = Some((packet.sent_at, snapshot));
            }
        }
        let (sent_at, snapshot) = newest?;
        self.delivered_at = now;
        self.first_sent_at = sent_at;
        if self.delivered > self.application_limited_until {
            self.application_limited_until = 0;
        }
        let interval = sent_at
            .saturating_sub(snapshot.first_sent_at)
            .max(now.saturating_sub(snapshot.delivered_at));
        if interval == 0 {
            return None;
        }
        let rate =
            (self.delivered - snapshot.delivered) as f64 * time::SECOND as f64 / interval as f64;
        Some(DeliveryRateSample {
            bytes_per_second: rate as u64,
            prior_delivered: snapshot.delivered,
            total_delivered: self.delivered,
            is_application_limited: snapshot.is_application_limited,
        })
    }
}
