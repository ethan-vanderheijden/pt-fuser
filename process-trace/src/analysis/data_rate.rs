use std::collections::VecDeque;

/// Bytes produced in the trace between two timestamps (in nanoseconds).
struct Update {
    start: u64,
    end: u64,
    bytes: u64,
}

/// All units are in nanoseconds.
/// Tracks data rate over a sliding window of the last `window_size` nanoseconds.
pub struct DataRateTracker {
    window_size: u64,
    // if current_bytes/current_time is None, then tracker isn't initialized yet
    current_bytes: Option<u64>,
    current_time: Option<u64>,
    /// oldest update is at the front, newest at the back
    updates: VecDeque<Update>,
    /// sum of `bytes` over all entries in `updates`
    total_bytes: u64,
}

impl DataRateTracker {
    /// `window_size` is the sliding window (in nanoseconds) over which the data rate is calculated.
    pub fn new(window_size: u64) -> Self {
        Self {
            window_size,
            current_bytes: None,
            current_time: None,
            updates: VecDeque::new(),
            total_bytes: 0,
        }
    }

    /// Returns the average data rate (in MiB/s) over the sliding window.
    pub fn rate(&self) -> f64 {
        (self.bytes_in_window() / self.window_size as f64) * 1_000_000_000.0 / 1024.0 / 1024.0
    }

    fn bytes_in_window(&self) -> f64 {
        let Some(current_time) = self.current_time else {
            return 0.0;
        };
        let window_start = current_time.saturating_sub(self.window_size);

        let mut bytes = self.total_bytes as f64;
        // the oldest update may straddle the start of the window. Assume its bytes were evenly
        // distributed over its duration and only count the portion inside the window.
        // (trimming guarantees front.end > window_start, so the duration is non-zero here)
        if let Some(front) = self.updates.front()
            && front.start < window_start
        {
            let ratio_outside =
                (window_start - front.start) as f64 / (front.end - front.start) as f64;
            bytes -= front.bytes as f64 * ratio_outside;
        }
        bytes
    }

    pub fn update(&mut self, bytes: u64, timestamp: u64) {
        if let (Some(current_time), Some(current_bytes)) = (self.current_time, self.current_bytes) {
            if timestamp < current_time || bytes < current_bytes {
                return;
            }

            let byte_delta = bytes - current_bytes;
            if byte_delta > 0 {
                match self.updates.back_mut() {
                    // many updates do not increase the timestamp at all
                    // we should coalesce them into a single update
                    Some(last) if last.start == timestamp && last.end == timestamp => {
                        last.bytes += byte_delta;
                    }
                    _ => self.updates.push_back(Update {
                        start: current_time,
                        end: timestamp,
                        bytes: byte_delta,
                    }),
                }
                self.total_bytes += byte_delta;
            }

            let window_start = timestamp.saturating_sub(self.window_size);
            while let Some(front) = self.updates.front()
                && front.end <= window_start
            {
                self.total_bytes -= front.bytes;
                self.updates.pop_front();
            }
        }
        self.current_bytes = Some(bytes);
        self.current_time = Some(timestamp);
    }
}

#[cfg(test)]
mod test {
    use super::*;

    const WINDOW: u64 = 1000;
    const BASE: u64 = 1_790_560_333_700;

    fn tracker() -> DataRateTracker {
        DataRateTracker::new(WINDOW)
    }

    fn total(t: &DataRateTracker) -> f64 {
        t.bytes_in_window()
    }

    #[test]
    fn new_tracker_is_zeroed() {
        let t = tracker();
        assert_eq!(total(&t), 0.0);
        assert_eq!(t.rate(), 0.0);
    }

    #[test]
    fn first_update_only_sets_baseline() {
        let mut t = tracker();
        t.update(500, 250);
        assert_eq!(total(&t), 0.0);
    }

    #[test]
    fn updates_within_window_are_summed() {
        let mut t = tracker();
        t.update(0, 10);
        t.update(100, 60);
        t.update(150, 500);
        assert_eq!(total(&t), 150.0);
    }

    #[test]
    fn zero_byte_updates_are_not_stored() {
        let mut t = tracker();
        t.update(0, 0);
        t.update(0, 100);
        t.update(0, 200);
        assert!(t.updates.is_empty());
    }

    #[test]
    fn old_updates_slide_out_of_window() {
        let mut t = tracker();
        t.update(0, 0);
        t.update(100, 99);
        assert_eq!(total(&t), 100.0);

        // advance exactly one full window with no new bytes
        t.update(100, 99 + WINDOW);
        assert_eq!(total(&t), 0.0);
        assert!(t.updates.is_empty());
        assert_eq!(t.total_bytes, 0);
    }

    #[test]
    fn update_straddling_window_start_counts_proportionally() {
        let mut t = tracker();
        t.update(0, 0);
        t.update(100, 100);
        // window is now [50, 1050], so half of the first update is inside it
        t.update(100, 1050);
        assert_eq!(total(&t), 50.0);
    }

    #[test]
    fn update_longer_than_window_counts_only_overlap() {
        let mut t = tracker();
        t.update(0, 0);
        t.update(4000, 4 * WINDOW);
        assert_eq!(total(&t), 1000.0);
    }

    #[test]
    fn out_of_order_updates_are_ignored() {
        let mut t = tracker();
        t.update(100, 500);
        t.update(50, 600); // bytes went backwards
        t.update(200, 400); // time went backwards
        assert_eq!(total(&t), 0.0);

        // baseline is still (100, 500)
        t.update(300, 550);
        assert_eq!(total(&t), 200.0);
    }

    #[test]
    fn bytes_at_repeated_timestamp_are_not_lost() {
        let mut t = tracker();
        t.update(0, 10);
        t.update(50, 10);
        t.update(100, 60);
        assert_eq!(total(&t), 100.0);
    }

    #[test]
    fn updates_at_repeated_timestamp_are_coalesced() {
        let mut t = tracker();
        t.update(0, 0);
        t.update(10, 100);
        t.update(20, 100);
        t.update(30, 100);
        t.update(40, 100);
        assert_eq!(t.updates.len(), 2);
        assert_eq!(total(&t), 40.0);
    }

    #[test]
    fn rate_is_mib_per_second_over_whole_window() {
        let mut t = tracker();
        t.update(0, BASE);
        t.update(1024 * 1024, BASE + 50);
        // 1 MiB over a 1000ns window
        let expected = 1_000_000.0;
        assert!((t.rate() - expected).abs() < 1e-6 * expected);
    }
}
