//! Temporary source-scan plant; the managed detector never executes this wait.
fn planted_wall_clock_wait() { std::thread::sleep(std::time::Duration::from_secs(1)); }
