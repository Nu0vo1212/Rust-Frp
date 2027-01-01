/// 官方 `ClassifyNATFeature` 的 Rust 镜像。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NatFeature {
    pub(crate) nat_type: &'static str,
    pub(crate) behavior: &'static str,
    pub(crate) ports_difference: i64,
    pub(crate) regular_ports_change: bool,
    pub(crate) public_network: bool,
}

pub(crate) fn split_host_port(addr: &str) -> Result<(String, String), String> {
    if let Ok(sa) = addr.parse::<std::net::SocketAddr>() {
        return Ok((sa.ip().to_string(), sa.port().to_string()));
    }
    // 兼容带方括号的 IPv6 与主机名；官方位置只会拿到 IP。
    if let Some((host, port)) = addr.rsplit_once(':') {
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if !host.is_empty() && port.parse::<u16>().is_ok() {
            return Ok((host.to_string(), port.to_string()));
        }
    }
    Err(format!("invalid address: {addr}"))
}

pub(crate) fn parse_ips(addrs: &[String]) -> Vec<String> {
    addrs
        .iter()
        .filter_map(|a| split_host_port(a).ok().map(|(ip, _)| ip))
        .collect()
}

pub(crate) fn classify_nat_feature(
    addresses: &[String],
    local_ips: &[String],
) -> Result<NatFeature, String> {
    if addresses.len() <= 1 {
        return Err("not enough addresses".to_string());
    }
    let mut feature = NatFeature {
        nat_type: "EasyNAT",
        behavior: "BehaviorNoChange",
        ports_difference: 0,
        regular_ports_change: false,
        public_network: false,
    };
    let mut ip_changed = false;
    let mut port_changed = false;
    let mut base_ip = String::new();
    let mut base_port = String::new();
    let mut port_max = 0i64;
    let mut port_min = 0i64;

    for addr in addresses {
        let (ip, port) = split_host_port(addr)?;
        let port_num = port
            .parse::<i64>()
            .map_err(|_| format!("invalid port in {addr}"))?;
        if local_ips.iter().any(|local| local == &ip) {
            feature.public_network = true;
        }
        if base_ip.is_empty() {
            base_ip = ip;
            base_port = port;
            port_max = port_num;
            port_min = port_num;
            continue;
        }
        port_max = port_max.max(port_num);
        port_min = port_min.min(port_num);
        if base_ip != ip {
            ip_changed = true;
        }
        if base_port != port {
            port_changed = true;
        }
    }

    if ip_changed && port_changed {
        feature.nat_type = "HardNAT";
        feature.behavior = "BehaviorBothChanged";
    } else if ip_changed {
        feature.nat_type = "HardNAT";
        feature.behavior = "BehaviorIPChanged";
    } else if port_changed {
        feature.nat_type = "HardNAT";
        feature.behavior = "BehaviorPortChanged";
    }
    if feature.behavior == "BehaviorPortChanged" {
        feature.ports_difference = port_max - port_min;
        feature.regular_ports_change = (1..=5).contains(&feature.ports_difference);
    }
    Ok(feature)
}

pub(crate) fn classify_feature_count(features: &[&NatFeature]) -> (usize, usize, usize) {
    let mut easy = 0;
    let mut hard = 0;
    let mut regular = 0;
    for f in features {
        if f.nat_type == "EasyNAT" {
            easy += 1;
        } else {
            hard += 1;
            if f.regular_ports_change {
                regular += 1;
            }
        }
    }
    (easy, hard, regular)
}
