use std::convert::Infallible;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::Deref;
use std::str::FromStr;

use axum::extract::{ConnectInfo, FromRequestParts};
use http::HeaderMap;
use http::request::Parts;
use ipnet::IpNet;
use laravel::http::Request;

use crate::config::AuthGuardConfig;

/// Error returned when a trusted proxy specification is invalid.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "invalid trusted proxy entry `{0}`: expected an IP, CIDR (e.g. 10.0.0.0/8), `none`, `loopback`, `private`, or `*`"
)]
pub struct InvalidTrustedProxy(pub String);

/// Strategy for deciding whether the immediate peer address is a trusted reverse proxy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum ProxyTrustMode {
    /// Never trust forwarded headers (default, fail-closed against IP spoofing).
    #[default]
    None,
    /// Trust any immediate peer (appropriate only when the app is strictly unreachable except
    /// through a managed edge proxy).
    All,
    /// Trust peers matching any configured IP/CIDR network.
    Networks(Vec<IpNet>),
}

/// Configuration for trusted-proxy-aware client IP extraction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedProxyConfig {
    pub mode: ProxyTrustMode,
    pub trust_cf_connecting_ip: bool,
    pub trust_x_real_ip: bool,
    pub trust_x_forwarded_for: bool,
}

impl Default for TrustedProxyConfig {
    fn default() -> Self {
        Self::none()
    }
}

impl TrustedProxyConfig {
    /// Fail-closed default: ignores all forwarding headers and returns the direct peer IP.
    #[must_use]
    pub const fn none() -> Self {
        Self {
            mode: ProxyTrustMode::None,
            trust_cf_connecting_ip: false,
            trust_x_real_ip: false,
            trust_x_forwarded_for: true,
        }
    }

    /// Trusts loopback proxies only (`127.0.0.0/8`, `::1/128`).
    #[must_use]
    pub fn loopback() -> Self {
        Self::from_networks(loopback_networks())
    }

    /// Trusts loopback and RFC 1918 / ULA private proxy networks (`127.0.0.0/8`, `10.0.0.0/8`,
    /// `172.16.0.0/12`, `192.168.0.0/16`, `::1/128`, `fc00::/7`).
    #[must_use]
    pub fn private_networks() -> Self {
        Self::from_networks(private_and_loopback_networks())
    }

    /// Trusts all proxies (`*`). Only enable when direct public traffic cannot bypass your proxy.
    #[must_use]
    pub const fn trust_all() -> Self {
        Self {
            mode: ProxyTrustMode::All,
            trust_cf_connecting_ip: false,
            trust_x_real_ip: false,
            trust_x_forwarded_for: true,
        }
    }

    /// Trusts the given explicit list of proxy networks.
    #[must_use]
    pub fn from_networks(networks: Vec<IpNet>) -> Self {
        Self {
            mode: if networks.is_empty() {
                ProxyTrustMode::None
            } else {
                ProxyTrustMode::Networks(networks)
            },
            trust_cf_connecting_ip: false,
            trust_x_real_ip: false,
            trust_x_forwarded_for: true,
        }
    }

    /// Parses a comma-separated proxy trust list supporting presets (`none`, `loopback`,
    /// `private`, `*`) and explicit IPs or CIDRs (e.g. `10.0.0.0/8,172.16.0.0/12`).
    pub fn parse(raw: &str) -> Result<Self, InvalidTrustedProxy> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
            return Ok(Self::none());
        }

        let mut networks = Vec::new();
        for entry in trimmed.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if entry == "*" {
                return Ok(Self::trust_all());
            }
            if entry.eq_ignore_ascii_case("none") {
                continue;
            }
            if entry.eq_ignore_ascii_case("loopback") {
                networks.extend(loopback_networks());
                continue;
            }
            if entry.eq_ignore_ascii_case("private") {
                networks.extend(private_and_loopback_networks());
                continue;
            }

            let net = IpNet::from_str(entry)
                .or_else(|_| IpAddr::from_str(entry).map(|ip| IpNet::from(ip.to_canonical())))
                .map_err(|_| InvalidTrustedProxy(entry.to_owned()))?;
            networks.push(net);
        }

        Ok(Self::from_networks(networks))
    }

    /// Returns `true` if `ip` belongs to a configured trusted proxy.
    #[must_use]
    pub fn is_trusted_proxy(&self, ip: IpAddr) -> bool {
        let canonical = ip.to_canonical();
        match &self.mode {
            ProxyTrustMode::None => false,
            ProxyTrustMode::All => true,
            ProxyTrustMode::Networks(nets) => nets.iter().any(|net| net.contains(&canonical)),
        }
    }
}

/// Trusted-proxy-aware client IP extractor.
///
/// Prevents IP spoofing by ignoring `CF-Connecting-IP`, `X-Real-IP`, and `X-Forwarded-For` unless
/// the immediate socket peer is a configured trusted proxy. For `X-Forwarded-For`, walks the chain
/// from **right to left** and picks the rightmost IP that is not itself a trusted proxy so a
/// client-injected left-hand header value can never forge the caller's IP.
///
/// Can be used either as an Axum/Laravel handler extractor (`ip: RealClientIp`) or called directly
/// with [`RealClientIp::from_request`] / [`RealClientIp::from_headers`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RealClientIp(pub IpAddr);

impl RealClientIp {
    /// Returns the resolved canonical client [`IpAddr`].
    #[must_use]
    pub const fn ip(self) -> IpAddr {
        self.0
    }

    /// Resolves the real client IP from a Laravel [`Request`] and explicit [`TrustedProxyConfig`].
    #[must_use]
    pub fn from_request(request: &Request, config: &TrustedProxyConfig) -> Self {
        let peer = request
            .extension::<ConnectInfo<SocketAddr>>()
            .map(|info| info.0.ip().to_canonical())
            .or_else(|| {
                let ip = request.ip().to_canonical();
                (!ip.is_unspecified()).then_some(ip)
            });

        Self::from_headers(request.headers(), peer, config)
    }

    /// Resolves the real client IP from raw HTTP headers, optional peer IP, and proxy trust config.
    #[must_use]
    pub fn from_headers(
        headers: &HeaderMap,
        peer: Option<IpAddr>,
        config: &TrustedProxyConfig,
    ) -> Self {
        let peer = peer.map(|ip| ip.to_canonical());
        let peer_is_trusted = match (&config.mode, peer) {
            (ProxyTrustMode::None, _) => false,
            (ProxyTrustMode::All, _) => true,
            (ProxyTrustMode::Networks(_), Some(ip)) => config.is_trusted_proxy(ip),
            (ProxyTrustMode::Networks(_), None) => {
                tracing::warn!(
                    "RealClientIp configured with ProxyTrustMode::Networks, but ConnectInfo/peer IP is missing; failing closed to 0.0.0.0"
                );
                false
            }
        };

        if !peer_is_trusted {
            return Self(peer.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)));
        }

        if config.trust_cf_connecting_ip
            && let Some(ip) = header_single_ip(headers, "cf-connecting-ip")
        {
            return Self(ip);
        }

        if config.trust_x_real_ip
            && let Some(ip) = header_single_ip(headers, "x-real-ip")
        {
            return Self(ip);
        }

        if config.trust_x_forwarded_for
            && let Some(ip) = resolve_x_forwarded_for(headers, peer, config)
        {
            return Self(ip);
        }

        Self(peer.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)))
    }
}

impl Deref for RealClientIp {
    type Target = IpAddr;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl fmt::Display for RealClientIp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl<S: Send + Sync> FromRequestParts<S> for RealClientIp {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let peer = parts
            .extensions
            .get::<ConnectInfo<SocketAddr>>()
            .map(|info| info.0.ip().to_canonical());

        let config = parts
            .extensions
            .get::<TrustedProxyConfig>()
            .cloned()
            .or_else(|| {
                laravel::config::config()
                    .get::<AuthGuardConfig>()
                    .map(AuthGuardConfig::trusted_proxy_config)
            })
            .unwrap_or_default();

        Ok(Self::from_headers(&parts.headers, peer, &config))
    }
}

fn header_single_ip(headers: &HeaderMap, name: &str) -> Option<IpAddr> {
    let mut all = headers.get_all(name).iter();
    let first = all.next()?;
    // Reject ambiguous duplicate single-value headers to avoid proxy smuggling discrepancies.
    if all.next().is_some() {
        return None;
    }
    let raw = first.to_str().ok()?.trim();
    if raw.contains(',') {
        return None;
    }
    parse_forwarded_ip(raw)
}

fn resolve_x_forwarded_for(
    headers: &HeaderMap,
    peer: Option<IpAddr>,
    config: &TrustedProxyConfig,
) -> Option<IpAddr> {
    let entries: Vec<IpAddr> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|val| val.to_str().ok())
        .flat_map(|val| val.split(','))
        .filter_map(parse_forwarded_ip)
        .collect();

    if entries.is_empty() {
        return None;
    }

    // Walk from right to left (closest hop first) and stop at the first hop that is NOT a trusted
    // proxy. When `TrustMode::All`, treat only the immediate peer IP as a proxy hop so a spoofed
    // left-hand entry cannot override the rightmost client IP added by the edge proxy.
    // If every entry in XFF is a trusted proxy, return `None` so callers fail closed to `peer`
    // rather than trusting an attacker-controlled leftmost entry.
    let is_proxy_hop = |candidate: IpAddr| match &config.mode {
        ProxyTrustMode::All => Some(candidate) == peer,
        _ => config.is_trusted_proxy(candidate),
    };

    entries
        .iter()
        .rev()
        .copied()
        .find(|candidate| !is_proxy_hop(*candidate))
}

/// Parses an IP address from a proxy header value, tolerating optional port (`203.0.113.5:1234`,
/// `[2001:db8::1]:443`) and normalizing IPv4-mapped IPv6 addresses (`::ffff:203.0.113.5`).
pub fn parse_forwarded_ip(raw: &str) -> Option<IpAddr> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }

    let ip = IpAddr::from_str(trimmed)
        .ok()
        .or_else(|| SocketAddr::from_str(trimmed).ok().map(|sa| sa.ip()))
        .or_else(|| {
            let unbracketed = trimmed.strip_prefix('[')?.strip_suffix(']')?;
            IpAddr::from_str(unbracketed).ok()
        })?;

    Some(ip.to_canonical())
}

fn loopback_networks() -> Vec<IpNet> {
    vec![
        "127.0.0.0/8".parse().expect("valid CIDR"),
        "::1/128".parse().expect("valid CIDR"),
    ]
}

fn private_and_loopback_networks() -> Vec<IpNet> {
    vec![
        "127.0.0.0/8".parse().expect("valid CIDR"),
        "10.0.0.0/8".parse().expect("valid CIDR"),
        "172.16.0.0/12".parse().expect("valid CIDR"),
        "192.168.0.0/16".parse().expect("valid CIDR"),
        "::1/128".parse().expect("valid CIDR"),
        "fc00::/7".parse().expect("valid CIDR"),
    ]
}
