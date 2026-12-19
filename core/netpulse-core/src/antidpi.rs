use crate::config::{AntiDpiConfig, AntiDpiMode};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::time::{sleep, Duration};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSniInfo {
    pub hostname: String,
    pub sni_payload_offset: usize,
}

pub fn parse_tls_client_hello_sni(data: &[u8]) -> Option<TlsSniInfo> {
    if data.len() < 43 || data[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let payload_end = (5 + rec_len).min(data.len());
    let payload = &data[5..payload_end];

    if payload.len() < 38 || payload[0] != 0x01 {
        return None;
    }

    let mut pos = 4 + 2 + 32;
    if pos >= payload.len() {
        return None;
    }
    let sid_len = payload[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > payload.len() {
        return None;
    }
    let cs_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos + 1 > payload.len() {
        return None;
    }
    let comp_len = payload[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > payload.len() {
        return None;
    }
    let ext_total_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total_len).min(payload.len());

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([payload[pos], payload[pos + 1]]);
        let ext_len = u16::from_be_bytes([payload[pos + 2], payload[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let list_len = u16::from_be_bytes([payload[pos], payload[pos + 1]]) as usize;
            let mut sp = pos + 2;
            let sp_end = (sp + list_len).min(pos + ext_len);
            while sp + 3 <= sp_end {
                let name_type = payload[sp];
                let name_len = u16::from_be_bytes([payload[sp + 1], payload[sp + 2]]) as usize;
                sp += 3;
                if sp + name_len > sp_end {
                    break;
                }
                if name_type == 0x00 {
                    let host = String::from_utf8_lossy(&payload[sp..sp + name_len]).to_string();
                    return Some(TlsSniInfo {
                        hostname: host,
                        sni_payload_offset: sp,
                    });
                }
                sp += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

pub fn parse_http_host(data: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(data).ok()?;
    let methods = [
        "GET ", "POST ", "HEAD ", "PUT ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ",
    ];
    if !methods.iter().any(|m| text.starts_with(m)) {
        return None;
    }
    for line in text.split("\r\n").skip(1) {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                let trimmed = v.trim();
                let host = trimmed.split(':').next().unwrap_or(trimmed);
                if !host.is_empty() {
                    return Some(host.to_string());
                }
            }
        }
    }
    None
}

pub fn split_tls_records(data: &[u8], split_points: &[usize]) -> Vec<Vec<u8>> {
    if data.len() < 6 || data[0] != 0x16 {
        return vec![data.to_vec()];
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if 5 + rec_len > data.len() {
        return vec![data.to_vec()];
    }

    let ver_hi = data[1];
    let ver_lo = data[2];
    let payload = &data[5..5 + rec_len];
    let trailing = &data[5 + rec_len..];

    let mut cuts: Vec<usize> = split_points
        .iter()
        .copied()
        .filter(|&p| p > 0 && p < payload.len())
        .collect();
    cuts.sort_unstable();
    cuts.dedup();

    if cuts.is_empty() {
        return vec![data.to_vec()];
    }

    let mut chunks = Vec::with_capacity(cuts.len() + 2);
    let mut prev = 0usize;
    for cut in cuts {
        let part = &payload[prev..cut];
        let mut rec = Vec::with_capacity(5 + part.len());
        rec.push(0x16);
        rec.push(ver_hi);
        rec.push(ver_lo);
        rec.extend_from_slice(&(part.len() as u16).to_be_bytes());
        rec.extend_from_slice(part);
        chunks.push(rec);
        prev = cut;
    }
    if prev < payload.len() {
        let part = &payload[prev..];
        let mut rec = Vec::with_capacity(5 + part.len());
        rec.push(0x16);
        rec.push(ver_hi);
        rec.push(ver_lo);
        rec.extend_from_slice(&(part.len() as u16).to_be_bytes());
        rec.extend_from_slice(part);
        chunks.push(rec);
    }
    if !trailing.is_empty() {
        chunks.push(trailing.to_vec());
    }
    chunks
}

pub fn build_desync_segments(data: &[u8], cfg: &AntiDpiConfig) -> Vec<Vec<u8>> {
    if cfg.mode == AntiDpiMode::Off || data.is_empty() {
        return vec![data.to_vec()];
    }

    if data[0] == 0x16 && data.len() > 10 {
        let sni_info = parse_tls_client_hello_sni(data);
        match cfg.mode {
            AntiDpiMode::Off => return vec![data.to_vec()],
            AntiDpiMode::TlsRecordSplit => {
                let cut = sni_info
                    .as_ref()
                    .map(|s| s.sni_payload_offset + (s.hostname.len() / 2).max(1))
                    .unwrap_or(cfg.split_pos.max(2));
                return split_tls_records(data, &[cut]);
            }
            AntiDpiMode::TlsMultiSplit | AntiDpiMode::Aggressive => {
                let mut cuts = vec![cfg.split_pos.max(1)];
                if let Some(sni) = sni_info {
                    cuts.push(sni.sni_payload_offset);
                    cuts.push(sni.sni_payload_offset + (sni.hostname.len() / 2).max(1));
                }
                return split_tls_records(data, &cuts);
            }
            AntiDpiMode::TcpFragment => {
                let pos = cfg.split_pos.clamp(1, data.len().saturating_sub(1).max(1));
                if pos < data.len() {
                    return vec![data[..pos].to_vec(), data[pos..].to_vec()];
                }
            }
        }
    }

    if cfg.http_host_split && parse_http_host(data).is_some() {
        if let Some(idx) = find_subslice_ascii_case(data, b"\r\nhost:") {
            let cut = (idx + 5).min(data.len().saturating_sub(1));
            if cut > 0 && cut < data.len() {
                return vec![data[..cut].to_vec(), data[cut..].to_vec()];
            }
        }
    }

    vec![data.to_vec()]
}

fn find_subslice_ascii_case(haystack: &[u8], needle_lower: &[u8]) -> Option<usize> {
    if needle_lower.is_empty() || haystack.len() < needle_lower.len() {
        return None;
    }
    for i in 0..=haystack.len() - needle_lower.len() {
        if haystack[i..i + needle_lower.len()]
            .iter()
            .zip(needle_lower.iter())
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
        {
            return Some(i);
        }
    }
    None
}

pub async fn write_initial_with_antidpi<W: AsyncWrite + Unpin>(
    writer: &mut W,
    data: &[u8],
    cfg: &AntiDpiConfig,
) -> std::io::Result<()> {
    let segments = build_desync_segments(data, cfg);
    for (idx, seg) in segments.iter().enumerate() {
        writer.write_all(seg).await?;
        writer.flush().await?;
        if idx + 1 < segments.len() && cfg.split_delay_ms > 0 {
            sleep(Duration::from_millis(cfg.split_delay_ms)).await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_client_hello(host: &str) -> Vec<u8> {
        let host_bytes = host.as_bytes();
        let sni_entry_len = 1 + 2 + host_bytes.len();
        let sni_ext_len = 2 + sni_entry_len;
        let mut hs = Vec::new();
        hs.push(0x01);
        hs.extend_from_slice(&[0x00, 0x00, 0x00]);
        hs.extend_from_slice(&[0x03, 0x03]);
        hs.extend_from_slice(&[0x11; 32]);
        hs.push(0x00);
        hs.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        hs.extend_from_slice(&[0x01, 0x00]);
        hs.extend_from_slice(&((4 + sni_ext_len) as u16).to_be_bytes());
        hs.extend_from_slice(&[0x00, 0x00]);
        hs.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
        hs.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
        hs.push(0x00);
        hs.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        hs.extend_from_slice(host_bytes);

        let hs_body_len = hs.len() - 4;
        hs[1] = ((hs_body_len >> 16) & 0xff) as u8;
        hs[2] = ((hs_body_len >> 8) & 0xff) as u8;
        hs[3] = (hs_body_len & 0xff) as u8;

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn tls_record_split_preserves_handshake_payload() {
        let ch = sample_client_hello("example.com");
        let sni = parse_tls_client_hello_sni(&ch).expect("sni");
        assert_eq!(sni.hostname, "example.com");
        let cfg = AntiDpiConfig {
            enabled_iphone: true,
            enabled_clients: true,
            mode: AntiDpiMode::TlsRecordSplit,
            split_pos: 2,
            split_delay_ms: 0,
            http_host_split: true,
            fake_ttl_enabled: false,
            fake_ttl_value: 3,
        };
        let segs = build_desync_segments(&ch, &cfg);
        assert_eq!(segs.len(), 2);
        let mut reassembled = Vec::new();
        for s in &segs {
            let l = u16::from_be_bytes([s[3], s[4]]) as usize;
            assert_eq!(5 + l, s.len());
            reassembled.extend_from_slice(&s[5..]);
        }
        assert_eq!(reassembled, &ch[5..]);
    }
}
