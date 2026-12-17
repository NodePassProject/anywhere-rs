use std::cmp::Ordering;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::value::RawValue;

#[derive(Clone, Copy, Debug, PartialEq, PartialOrd)]
pub struct Timestamp(f64);

impl Timestamp {
    pub const REFERENCE_EPOCH_SECONDS: i64 = 978_307_200;
    pub const DISTANT_PAST: Self = Self(-63_114_076_800.0);

    pub const fn new(time_interval_since_reference_date: f64) -> Self {
        Self(time_interval_since_reference_date)
    }

    pub fn now() -> Self {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        Self(
            (elapsed.as_secs() as i64 - Self::REFERENCE_EPOCH_SECONDS) as f64
                + f64::from(elapsed.subsec_nanos()) / 1e9,
        )
    }

    pub fn of_epoch_millis(millis: i64) -> Self {
        Self((millis - Self::REFERENCE_EPOCH_SECONDS * 1000) as f64 / 1000.0)
    }

    pub fn of_epoch_seconds(seconds: i64) -> Self {
        Self((seconds - Self::REFERENCE_EPOCH_SECONDS) as f64)
    }

    pub const fn time_interval_since_reference_date(self) -> f64 {
        self.0
    }

    pub fn epoch_millis(self) -> i64 {
        (self.0 * 1000.0).round() as i64 + Self::REFERENCE_EPOCH_SECONDS * 1000
    }

    pub fn adding(self, seconds: f64) -> Self {
        Self(self.0 + seconds)
    }

    pub fn seconds_since(self, other: Self) -> f64 {
        self.0 - other.0
    }

    pub fn latest(self, other: Self) -> Self {
        match self.0.total_cmp(&other.0) {
            Ordering::Less => other,
            Ordering::Equal | Ordering::Greater => self,
        }
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if !self.0.is_finite() {
            return serializer.serialize_f64(self.0);
        }
        RawValue::from_string(self.0.to_string())
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        f64::deserialize(deserializer).map(Self)
    }
}
