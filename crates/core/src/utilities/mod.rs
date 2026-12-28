pub mod anywhere_error;
pub mod log_buffer;
pub mod log_scope;
pub mod ordered_map;
pub mod traced_error;
pub mod uuid;

use std::time::{SystemTime, UNIX_EPOCH};

pub fn unix_time() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

pub use anywhere_base::{base64, hex};
