//! Interactive Terminal QR Code and Pairing Payload Generator
//!
//! Generates high-contrast ANSI UTF-8 block QR codes for terminal rendering,
//! exports standalone PNG images, and serializes compact enrollment payloads.
//!
//! Traces to: AG-SPEC-2026-V2 Section 2.3, [INV-002], [NFR-SEC-001], [REQ-OP-001]

use qrcode::render::unicode::Dense1x2;
use qrcode::QrCode;
use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

/// Errors arising during QR code generation, rendering, or file export.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum QrError {
    #[error("Failed to construct QR code matrix: {0}")]
    MatrixConstruction(String),

    #[error("Failed to serialize pairing payload to JSON: {0}")]
    Serialization(String),

    #[error("Failed to save QR code image file to {path}: {detail}")]
    ImageSave { path: String, detail: String },
}

/// Strips URI scheme prefixes (case-insensitive `https://`, `http://`, `grpcs://`, `grpc://`)
/// and any trailing path/slashes from an endpoint string so mobile gRPC channel builders
/// receive a canonical `host[:port]` target.
///
/// Traces to: [REQ-OP-001], [INV-002]
pub fn strip_uri_scheme(endpoint: &str) -> String {
    let trimmed = endpoint.trim();
    let without_scheme = if let Some((scheme, rest)) = trimmed.split_once("://") {
        if matches!(
            scheme.to_ascii_lowercase().as_str(),
            "https" | "http" | "grpcs" | "grpc"
        ) {
            rest
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    let authority = without_scheme
        .split_once('/')
        .map(|(auth, _)| auth)
        .unwrap_or(without_scheme);
    authority.trim_end_matches('/').to_string()
}

/// Normalizes a cluster endpoint into canonical `host:port` form for mobile QR payloads.
///
/// - Strips URI schemes (`http://`, `https://`, `grpc://`, `grpcs://`, case-insensitive) and paths.
/// - Rejects unspecified bind addresses (`0.0.0.0`, `::`, `[::]`) that mobile workers cannot route to.
/// - Appends `:{default_port}` when no port is present.
///
/// Traces to: [REQ-OP-001], [INV-002]
pub fn normalize_cluster_endpoint(endpoint: &str, default_port: u16) -> Result<String, String> {
    let authority = strip_uri_scheme(endpoint);
    if authority.is_empty() {
        return Err("Cluster endpoint cannot be empty".to_string());
    }

    let (host, has_port) = if authority.starts_with('[') {
        if let Some(end_bracket) = authority.find(']') {
            let host_part = &authority[..=end_bracket];
            let rest = &authority[end_bracket + 1..];
            let has_port = if rest.is_empty() {
                false
            } else if let Some(port_part) = rest.strip_prefix(':') {
                if port_part.parse::<u16>().is_ok_and(|p| p > 0) {
                    true
                } else {
                    return Err(format!("Invalid port in endpoint '{authority}'"));
                }
            } else {
                return Err(format!("Invalid port in endpoint '{authority}'"));
            };
            (host_part, has_port)
        } else {
            return Err(format!("Malformed IPv6 endpoint '{authority}'"));
        }
    } else if let Some((host_part, port_part)) = authority.rsplit_once(':') {
        if !host_part.contains(':') && port_part.parse::<u16>().is_ok_and(|p| p > 0) {
            (host_part, true)
        } else if authority.contains(':') && host_part.contains(':') {
            // Unbracketed IPv6 literal without port
            (authority.as_str(), false)
        } else {
            return Err(format!("Invalid port in endpoint '{authority}'"));
        }
    } else {
        (authority.as_str(), false)
    };

    if matches!(host, "0.0.0.0" | "::" | "[::]") {
        return Err(format!(
            "Cluster endpoint '{authority}' uses an unspecified bind address; pass --san <LAN_IP_OR_HOST:PORT>"
        ));
    }

    if has_port {
        Ok(authority)
    } else if host.contains(':') && !host.starts_with('[') {
        Ok(format!("[{host}]:{default_port}"))
    } else {
        Ok(format!("{host}:{default_port}"))
    }
}

/// Resolves direct connection IP/hostname and port for pairing payloads.
///
/// Priority:
/// 1. If cluster endpoint host is a reachable non-loopback, non-unspecified IP/hostname, use it.
/// 2. If cluster endpoint is loopback or unspecified:
///    a. Check `ANDROGRID_HOST_IP` environment variable override.
///    b. Fallback to `detect_outbound_lan_ipv4()`.
///
/// Traces to: [REQ-OP-001], [INV-001], [INV-002], Gate L-02
pub fn resolve_direct_pairing_endpoint(cluster_endpoint: &str) -> (Option<String>, Option<u16>) {
    let stripped = strip_uri_scheme(cluster_endpoint);
    if let Some((h, p)) = stripped.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            let host = h.trim_start_matches('[').trim_end_matches(']').to_string();

            // Check if host is an IP address or a hostname
            match host.parse::<std::net::IpAddr>() {
                Ok(ip) => {
                    // Host is a numeric IP
                    if ip.is_loopback() || ip.is_unspecified() {
                        // 1. Check explicit override ANDROGRID_HOST_IP
                        if let Ok(host_ip) = std::env::var("ANDROGRID_HOST_IP") {
                            let trimmed = host_ip.trim();
                            if let Ok(override_ip) = trimmed.parse::<std::net::IpAddr>() {
                                if !override_ip.is_loopback() && !override_ip.is_unspecified() {
                                    return (Some(trimmed.to_string()), Some(port));
                                }
                            }
                        }
                        // 2. Fallback to outbound LAN IPv4 detection
                        if let Some(lan_ip) = crate::config::detect_outbound_lan_ipv4() {
                            return (Some(lan_ip.to_string()), Some(port));
                        }
                        (None, Some(port))
                    } else {
                        // Routable numeric IP
                        (Some(host), Some(port))
                    }
                }
                Err(_) => {
                    // Host is a hostname (e.g. cluster.internal, localhost)
                    if host == "localhost" || host.is_empty() {
                        if let Ok(host_ip) = std::env::var("ANDROGRID_HOST_IP") {
                            let trimmed = host_ip.trim();
                            if let Ok(override_ip) = trimmed.parse::<std::net::IpAddr>() {
                                if !override_ip.is_loopback() && !override_ip.is_unspecified() {
                                    return (Some(trimmed.to_string()), Some(port));
                                }
                            }
                        }
                        if let Some(lan_ip) = crate::config::detect_outbound_lan_ipv4() {
                            return (Some(lan_ip.to_string()), Some(port));
                        }
                        (None, Some(port))
                    } else {
                        // Legitimate configured hostname authority (e.g., cluster.internal).
                        // Preserve the hostname as the sole pairing authority and omit conflicting
                        // direct IP hints so TLS SAN verification succeeds.
                        (None, Some(port))
                    }
                }
            }
        } else {
            (None, None)
        }
    } else {
        (None, None)
    }
}

/// Compact device pairing payload scanned by the Android worker.
///
/// Traces to: [INV-002], [NFR-SEC-001], [REQ-OP-001]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairingPayload {
    /// Control plane gRPC enrollment endpoint in canonical `host:port` format (no URI scheme).
    pub cluster_endpoint: String,

    /// Lowercase hexadecimal SHA-256 fingerprint of the cluster Root CA certificate.
    pub ca_fingerprint: String,

    /// Single-use cryptographic ephemeral pairing token.
    pub pairing_token: String,

    /// Pre-assigned node identifier (optional).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,

    /// Expiration timestamp in epoch seconds.
    pub expires_at_epoch_s: u64,

    /// Direct reachable host IP address for manual or fallback pairing (optional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_ip: Option<String>,

    /// Direct reachable host port for manual or fallback pairing (optional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub direct_port: Option<u16>,
}

impl PairingPayload {
    /// Constructs a PairingPayload builder with explicit direct endpoint IP and port.
    pub fn with_direct_endpoint(mut self, ip: impl Into<String>, port: u16) -> Self {
        self.direct_ip = Some(ip.into());
        self.direct_port = Some(port);
        self
    }

    /// Resolves direct host and port components, preferring direct_ip and direct_port
    /// if present, or deriving them from cluster_endpoint.
    pub fn parse_endpoint(&self, default_port: u16) -> (String, u16) {
        if let (Some(ref ip), Some(port)) = (&self.direct_ip, self.direct_port) {
            return (ip.clone(), port);
        }
        let stripped = strip_uri_scheme(&self.cluster_endpoint);
        if let Some((h, p)) = stripped.rsplit_once(':') {
            let port = p.parse::<u16>().unwrap_or(default_port);
            (
                h.trim_start_matches('[').trim_end_matches(']').to_string(),
                port,
            )
        } else {
            (stripped, default_port)
        }
    }

    /// Serializes the pairing payload to a compact JSON string, normalizing `cluster_endpoint`
    /// to canonical `host:port` format without URI scheme prefixes and encoding direct endpoint.
    pub fn to_compact_json(&self) -> Result<String, QrError> {
        let (derived_ip, derived_port) = if self.direct_ip.is_some() && self.direct_port.is_some() {
            (self.direct_ip.clone(), self.direct_port)
        } else {
            let stripped = strip_uri_scheme(&self.cluster_endpoint);
            if let Some((h, p)) = stripped.rsplit_once(':') {
                if let Ok(port) = p.parse::<u16>() {
                    let host = h.trim_start_matches('[').trim_end_matches(']').to_string();
                    if host != "127.0.0.1" && host != "localhost" && !host.is_empty() {
                        (Some(host), Some(port))
                    } else {
                        (None, None)
                    }
                } else {
                    (None, None)
                }
            } else {
                (None, None)
            }
        };

        let normalized = PairingPayload {
            cluster_endpoint: strip_uri_scheme(&self.cluster_endpoint),
            ca_fingerprint: self.ca_fingerprint.clone(),
            pairing_token: self.pairing_token.clone(),
            node_id: self.node_id.clone(),
            expires_at_epoch_s: self.expires_at_epoch_s,
            direct_ip: derived_ip,
            direct_port: derived_port,
        };
        serde_json::to_string(&normalized).map_err(|e| QrError::Serialization(e.to_string()))
    }

    /// Deserializes a pairing payload from a JSON string.
    pub fn from_json(json: &str) -> Result<Self, QrError> {
        serde_json::from_str(json).map_err(|e| QrError::Serialization(e.to_string()))
    }
}

/// Renders a high-contrast ANSI UTF-8 QR code string suitable for terminal display.
///
/// Uses half-block Unicode characters (`Dense1x2`) to render two vertically stacked
/// QR modules per character, ensuring a square aspect ratio in standard terminals.
///
/// Traces to: [REQ-OP-001]
///
/// # Arguments
/// * `content` - String to encode into the QR code matrix.
///
/// # Returns
/// * `Ok(String)` containing multi-line UTF-8 string with quiet zone.
/// * `Err(QrError)` if content exceeds QR matrix capacity.
pub fn render_ansi_qr(content: &str) -> Result<String, QrError> {
    let code =
        QrCode::new(content.as_bytes()).map_err(|e| QrError::MatrixConstruction(e.to_string()))?;

    let rendered = code
        .render::<Dense1x2>()
        .dark_color(Dense1x2::Light)
        .light_color(Dense1x2::Dark)
        .build();

    Ok(rendered)
}

/// Exports the QR code as a PNG image file.
///
/// Traces to: [REQ-OP-001]
///
/// # Arguments
/// * `content` - String to encode into the QR code matrix.
/// * `output_path` - Path where the PNG image should be saved.
///
/// # Returns
/// * `Ok(())` on successful file write.
/// * `Err(QrError)` on failure.
pub fn export_png(content: &str, output_path: &Path) -> Result<(), QrError> {
    let bytes = render_png_bytes(content)?;
    std::fs::write(output_path, bytes).map_err(|e| QrError::ImageSave {
        path: output_path.display().to_string(),
        detail: e.to_string(),
    })?;

    Ok(())
}

/// Renders the QR code into an in-memory PNG byte buffer.
///
/// Traces to: [REQ-OP-001], [INV-002]
///
/// # Arguments
/// * `content` - String to encode into the QR code matrix.
///
/// # Returns
/// * `Ok(Vec<u8>)` containing encoded PNG image bytes.
/// * `Err(QrError)` on failure.
pub fn render_png_bytes(content: &str) -> Result<Vec<u8>, QrError> {
    let code =
        QrCode::new(content.as_bytes()).map_err(|e| QrError::MatrixConstruction(e.to_string()))?;

    let image = code
        .render::<image::Luma<u8>>()
        .min_dimensions(300, 300)
        .build();

    let mut cursor = std::io::Cursor::new(Vec::new());
    image
        .write_to(&mut cursor, image::ImageFormat::Png)
        .map_err(|e| QrError::MatrixConstruction(e.to_string()))?;

    Ok(cursor.into_inner())
}

/// Renders the QR code into a Base64-encoded PNG data URL (`data:image/png;base64,...`).
///
/// Traces to: [REQ-OP-001], [INV-002]
///
/// # Arguments
/// * `content` - String to encode into the QR code matrix.
///
/// # Returns
/// * `Ok(String)` containing the Base64 data URL.
/// * `Err(QrError)` on failure.
pub fn render_png_data_url(content: &str) -> Result<String, QrError> {
    use base64::Engine;
    let bytes = render_png_bytes(content)?;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
    Ok(format!("data:image/png;base64,{b64}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pairing_payload_json_round_trip_strips_uri_scheme() {
        let payload = PairingPayload {
            cluster_endpoint: "https://192.168.1.50:50051".to_string(),
            ca_fingerprint: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .to_string(),
            pairing_token: "abcd1234efgh5678".to_string(),
            node_id: Some("worker-node-alpha".to_string()),
            expires_at_epoch_s: 1700000300,
            direct_ip: None,
            direct_port: None,
        };

        let json = payload
            .to_compact_json()
            .expect("Serialization must succeed");
        assert!(json.contains("cluster_endpoint"));
        assert!(!json.contains("https://"));
        assert!(json.contains("192.168.1.50:50051"));
        assert!(json.contains("ca_fingerprint"));
        assert!(json.contains("pairing_token"));
        assert!(json.contains("worker-node-alpha"));

        let deserialized = PairingPayload::from_json(&json).expect("Deserialization must succeed");
        assert_eq!(deserialized.cluster_endpoint, "192.168.1.50:50051");
        assert_eq!(deserialized.pairing_token, payload.pairing_token);
        assert_eq!(deserialized.direct_ip.as_deref(), Some("192.168.1.50"));
        assert_eq!(deserialized.direct_port, Some(50051));
    }

    #[test]
    fn test_pairing_payload_with_explicit_direct_endpoint() {
        let payload = PairingPayload {
            cluster_endpoint: "cluster.internal:50051".to_string(),
            ca_fingerprint: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                .to_string(),
            pairing_token: "tok123".to_string(),
            node_id: None,
            expires_at_epoch_s: 1800000000,
            direct_ip: None,
            direct_port: None,
        }
        .with_direct_endpoint("10.100.102.6", 50051);

        let json = payload.to_compact_json().expect("to_compact_json");
        let decoded = PairingPayload::from_json(&json).expect("from_json");
        assert_eq!(decoded.direct_ip.as_deref(), Some("10.100.102.6"));
        assert_eq!(decoded.direct_port, Some(50051));
        assert_eq!(
            decoded.parse_endpoint(50051),
            ("10.100.102.6".to_string(), 50051)
        );
    }

    #[test]
    fn test_strip_uri_scheme_normalizes_endpoints() {
        assert_eq!(
            strip_uri_scheme("https://10.0.2.2:50051/"),
            "10.0.2.2:50051"
        );
        assert_eq!(
            strip_uri_scheme("http://127.0.0.1:50051"),
            "127.0.0.1:50051"
        );
        assert_eq!(
            strip_uri_scheme("  192.168.1.10:50051  "),
            "192.168.1.10:50051"
        );
    }

    #[test]
    fn test_render_ansi_qr_non_empty() {
        let content = "https://127.0.0.1:50051?token=test";
        let qr = render_ansi_qr(content).expect("QR rendering must succeed");

        assert!(!qr.is_empty());
        // Verify output contains block characters
        assert!(qr.contains('\n'));
    }

    #[test]
    fn test_export_png_file_creation() {
        let content = "androgrid-pairing-test-payload";
        let temp_dir = std::env::temp_dir();
        let png_path = temp_dir.join("androgrid_test_qr.png");

        let res = export_png(content, &png_path);
        assert!(res.is_ok(), "PNG export should succeed: {:?}", res);
        assert!(png_path.exists());

        // Verify file is a valid non-empty PNG
        let bytes = std::fs::read(&png_path).expect("Read exported PNG");
        assert!(bytes.len() > 100);
        // PNG magic number: 0x89 0x50 0x4E 0x47 0x0D 0x0A 0x1A 0x0A
        assert_eq!(&bytes[..4], &[0x89, 0x50, 0x4E, 0x47]);

        let _ = std::fs::remove_file(&png_path);
    }

    #[test]
    fn test_normalize_cluster_endpoint() {
        assert_eq!(
            normalize_cluster_endpoint("HTTPS://192.168.1.50:50051/enroll", 50051).unwrap(),
            "192.168.1.50:50051"
        );
        assert_eq!(
            normalize_cluster_endpoint("grpc.androgrid.internal", 50051).unwrap(),
            "grpc.androgrid.internal:50051"
        );
        assert_eq!(
            normalize_cluster_endpoint("[::1]", 50051).unwrap(),
            "[::1]:50051"
        );
        assert!(normalize_cluster_endpoint("0.0.0.0:50051", 50051).is_err());
        assert!(normalize_cluster_endpoint("[::]:50051", 50051).is_err());
        assert!(normalize_cluster_endpoint("[::1]:badport", 50051).is_err());
        assert!(normalize_cluster_endpoint("[::1]:0", 50051).is_err());
        assert!(normalize_cluster_endpoint("127.0.0.1:0", 50051).is_err());
    }

    #[test]
    fn test_render_png_bytes_and_data_url() {
        let content = "androgrid-test-data-url";
        let bytes = render_png_bytes(content).expect("render_png_bytes must succeed");
        assert!(bytes.len() > 100);
        assert_eq!(&bytes[..4], &[0x89, 0x50, 0x4E, 0x47]);

        let data_url = render_png_data_url(content).expect("render_png_data_url must succeed");
        assert!(data_url.starts_with("data:image/png;base64,"));
        assert!(data_url.len() > 150);
    }

    #[test]
    fn test_resolve_direct_pairing_endpoint_honors_override_and_routable_hosts() {
        // Explicit physical endpoint
        let (ip, port) = resolve_direct_pairing_endpoint("192.168.1.50:50051");
        assert_eq!(ip.as_deref(), Some("192.168.1.50"));
        assert_eq!(port, Some(50051));

        // Loopback with explicit ANDROGRID_HOST_IP override
        std::env::set_var("ANDROGRID_HOST_IP", "10.200.1.5");
        let (ip_overridden, port_overridden) = resolve_direct_pairing_endpoint("127.0.0.1:50051");
        assert_eq!(ip_overridden.as_deref(), Some("10.200.1.5"));
        assert_eq!(port_overridden, Some(50051));
        std::env::remove_var("ANDROGRID_HOST_IP");

        // Loopback without override falls back to detect_outbound_lan_ipv4 or None
        let (ip_fallback, port_fallback) = resolve_direct_pairing_endpoint("127.0.0.1:50051");
        assert_eq!(port_fallback, Some(50051));
        if let Some(lan) = crate::config::detect_outbound_lan_ipv4() {
            assert_eq!(ip_fallback.as_deref(), Some(lan.to_string().as_str()));
        }
    }
}
