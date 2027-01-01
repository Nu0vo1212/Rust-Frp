/// 官方 `RecommandBehavior` 的 Rust 镜像。
#[derive(Clone, Copy, Default, Debug)]
pub(crate) struct RecommandBehavior {
    pub(crate) role: &'static str,
    pub(crate) ttl: i64,
    pub(crate) send_delay_ms: i64,
    pub(crate) ports_range_number: i64,
    pub(crate) ports_random_number: i64,
    pub(crate) listen_random_ports: i64,
}

pub(crate) const fn behavior(
    role: &'static str,
    ttl: i64,
    send_delay_ms: i64,
    ports_range_number: i64,
    ports_random_number: i64,
    listen_random_ports: i64,
) -> RecommandBehavior {
    RecommandBehavior {
        role,
        ttl,
        send_delay_ms,
        ports_range_number,
        ports_random_number,
        listen_random_ports,
    }
}

pub(crate) const SENDER: &str = "sender";
pub(crate) const RECEIVER: &str = "receiver";

// 完全照抄官方 `analysis.go` 的 mode0Behaviors。
pub(crate) const MODE0: &[(RecommandBehavior, RecommandBehavior)] = &[
    (
        behavior(SENDER, 0, 0, 0, 0, 0),
        behavior(RECEIVER, 7, 0, 0, 0, 0),
    ),
    (
        behavior(RECEIVER, 7, 0, 0, 0, 0),
        behavior(SENDER, 0, 0, 0, 0, 0),
    ),
    (
        behavior(SENDER, 0, 0, 0, 0, 0),
        behavior(RECEIVER, 4, 0, 0, 0, 0),
    ),
    (
        behavior(RECEIVER, 4, 0, 0, 0, 0),
        behavior(SENDER, 0, 0, 0, 0, 0),
    ),
    (
        behavior(SENDER, 0, 0, 0, 0, 0),
        behavior(RECEIVER, 0, 0, 0, 0, 0),
    ),
    (
        behavior(RECEIVER, 0, 0, 0, 0, 0),
        behavior(SENDER, 0, 0, 0, 0, 0),
    ),
    (
        behavior(SENDER, 0, 5000, 0, 0, 0),
        behavior(RECEIVER, 0, 0, 0, 0, 0),
    ),
    (
        behavior(SENDER, 0, 10000, 0, 0, 0),
        behavior(RECEIVER, 0, 0, 0, 0, 0),
    ),
    (
        behavior(RECEIVER, 0, 0, 0, 0, 0),
        behavior(SENDER, 0, 5000, 0, 0, 0),
    ),
    (
        behavior(RECEIVER, 0, 0, 0, 0, 0),
        behavior(SENDER, 0, 10000, 0, 0, 0),
    ),
];

pub(crate) const MODE1: &[(RecommandBehavior, RecommandBehavior)] = &[
    (
        behavior(SENDER, 0, 0, 0, 0, 0),
        behavior(RECEIVER, 7, 0, 10, 0, 0),
    ),
    (
        behavior(SENDER, 0, 2000, 0, 0, 0),
        behavior(RECEIVER, 7, 0, 10, 0, 0),
    ),
    (
        behavior(SENDER, 0, 0, 0, 0, 0),
        behavior(RECEIVER, 4, 0, 10, 0, 0),
    ),
    (
        behavior(SENDER, 0, 2000, 0, 0, 0),
        behavior(RECEIVER, 4, 0, 10, 0, 0),
    ),
    (
        behavior(SENDER, 0, 0, 0, 0, 0),
        behavior(RECEIVER, 0, 0, 10, 0, 0),
    ),
    (
        behavior(SENDER, 0, 2000, 0, 0, 0),
        behavior(RECEIVER, 0, 0, 10, 0, 0),
    ),
];

pub(crate) const MODE2: &[(RecommandBehavior, RecommandBehavior)] = &[
    (
        behavior(SENDER, 0, 3000, 0, 1000, 0),
        behavior(RECEIVER, 7, 0, 0, 0, 256),
    ),
    (
        behavior(SENDER, 0, 3000, 0, 1000, 0),
        behavior(RECEIVER, 4, 0, 0, 0, 256),
    ),
    (
        behavior(SENDER, 0, 3000, 0, 1000, 0),
        behavior(RECEIVER, 0, 0, 0, 0, 256),
    ),
];

pub(crate) const MODE3: &[(RecommandBehavior, RecommandBehavior)] = &[
    (
        behavior(SENDER, 0, 0, 10, 0, 0),
        behavior(RECEIVER, 7, 0, 10, 0, 0),
    ),
    (
        behavior(SENDER, 0, 0, 10, 0, 0),
        behavior(RECEIVER, 4, 0, 10, 0, 0),
    ),
    (
        behavior(SENDER, 0, 0, 10, 0, 0),
        behavior(RECEIVER, 0, 0, 10, 0, 0),
    ),
    (
        behavior(RECEIVER, 7, 0, 10, 0, 0),
        behavior(SENDER, 0, 0, 10, 0, 0),
    ),
    (
        behavior(RECEIVER, 4, 0, 10, 0, 0),
        behavior(SENDER, 0, 0, 10, 0, 0),
    ),
    (
        behavior(RECEIVER, 0, 0, 10, 0, 0),
        behavior(SENDER, 0, 0, 10, 0, 0),
    ),
];

pub(crate) const MODE4: &[(RecommandBehavior, RecommandBehavior)] = &[
    (
        behavior(SENDER, 0, 3000, 0, 1000, 0),
        behavior(RECEIVER, 7, 0, 2, 0, 256),
    ),
    (
        behavior(SENDER, 0, 3000, 0, 1000, 0),
        behavior(RECEIVER, 4, 0, 2, 0, 256),
    ),
    (
        behavior(SENDER, 0, 3000, 0, 1000, 0),
        behavior(RECEIVER, 0, 0, 2, 0, 256),
    ),
];

pub(crate) fn behaviors_by_mode(mode: i64) -> &'static [(RecommandBehavior, RecommandBehavior)] {
    match mode {
        1 => MODE1,
        2 => MODE2,
        3 => MODE3,
        4 => MODE4,
        _ => MODE0,
    }
}
