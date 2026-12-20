use crate::config::{AntiDpiConfig, AntiDpiMode, TtlConfig};
use crate::darwin;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::time::{sleep, Duration};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSniInfo {
    pub hostname: String,
    pub hostname_offset: usize,
    pub hostname_len: usize,
}

pub fn parse_tls_client_hello_sni(data: &[u8]) -> Option<TlsSniInfo> {
    if data.len() < 43 || data[0] != 0x16 || data[5] != 0x01 {
        return None;
    }
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let end = (5 + record_len).min(data.len());
    let mut pos = 5 + 4 + 2 + 32; // record(5) + handshake(4) + version(2) + random(32)
    if pos >= end {
        return None;
    }

    let session_id_len = data[pos] as usize;
    pos += 1 + session_id_len;
    if pos + 2 > end {
        return None;
    }

    let cipher_suites_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2 + cipher_suites_len;
    if pos + 1 > end {
        return None;
    }

    let comp_len = data[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > end {
        return None;
    }

    let ext_total_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total_len).min(end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([data[pos], data[pos + 1]]);
        let ext_len = u16::from_be_bytes([data[pos + 2], data[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let mut s_pos = pos + 2; // skip server_name_list_length
            while s_pos + 3 <= pos + ext_len {
                let name_type = data[s_pos];
                let name_len = u16::from_be_bytes([data[s_pos + 1], data[s_pos + 2]]) as usize;
                s_pos += 3;
                if name_type == 0x00 && s_pos + name_len <= pos + ext_len {
                    let hostname = String::from_utf8_lossy(&data[s_pos..s_pos + name_len])
                        .trim()
                        .to_ascii_lowercase();
                    return Some(TlsSniInfo {
                        hostname,
                        hostname_offset: s_pos,
                        hostname_len: name_len,
                    });
                }
                s_pos += name_len;
            }
        }
        pos += ext_len;
    }

    None
}

pub fn parse_http_host(data: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(data).ok()?;
    for line in text.lines() {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("host") {
                let host = v.trim();
                let no_port = host.split(':').next().unwrap_or(host);
                return Some(no_port.to_ascii_lowercase());
            }
        }
    }
    None
}

pub fn split_tls_record_payload(record: &[u8], split_at_payload: usize) -> Option<Vec<Vec<u8>>> {
    if record.len() < 10 || record[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if 5 + rec_len > record.len() || rec_len < 4 {
        return None;
    }
    let payload = &record[5..5 + rec_len];
    let cut = split_at_payload.clamp(1, payload.len() - 1);
    let p1 = &payload[..cut];
    let p2 = &payload[cut..];

    let mut r1 = Vec::with_capacity(5 + p1.len());
    r1.extend_from_slice(&[record[0], record[1], record[2]]);
    r1.extend_from_slice(&(p1.len() as u16).to_be_bytes());
    r1.extend_from_slice(p1);

    let mut r2 = Vec::with_capacity(5 + p2.len() + (record.len() - (5 + rec_len)));
    r2.extend_from_slice(&[record[0], record[1], record[2]]);
    r2.extend_from_slice(&(p2.len() as u16).to_be_bytes());
    r2.extend_from_slice(p2);
    if record.len() > 5 + rec_len {
        r2.extend_from_slice(&record[5 + rec_len..]);
    }

    Some(vec![r1, r2])
}

pub fn split_tls_record_multi(record: &[u8], chunk_sizes: &[usize]) -> Option<Vec<Vec<u8>>> {
    if record.len() < 12 || record[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if 5 + rec_len > record.len() || rec_len < 6 {
        return None;
    }
    let payload = &record[5..5 + rec_len];
    let mut out = Vec::new();
    let mut off = 0usize;

    for &sz in chunk_sizes {
        if off >= payload.len() {
            break;
        }
        let end = (off + sz.max(1)).min(payload.len());
        let part = &payload[off..end];
        let mut r = Vec::with_capacity(5 + part.len());
        r.extend_from_slice(&[record[0], record[1], record[2]]);
        r.extend_from_slice(&(part.len() as u16).to_be_bytes());
        r.extend_from_slice(part);
        out.push(r);
        off = end;
    }

    if off < payload.len() {
        let part = &payload[off..];
        let mut r = Vec::with_capacity(5 + part.len());
        r.extend_from_slice(&[record[0], record[1], record[2]]);
        r.extend_from_slice(&(part.len() as u16).to_be_bytes());
        r.extend_from_slice(part);
        out.push(r);
    }

    if record.len() > 5 + rec_len {
        out.push(record[5 + rec_len..].to_vec());
    }

    Some(out)
}

pub fn plan_antidpi_segments(data: &[u8], cfg: &AntiDpiConfig) -> Vec<Vec<u8>> {
    if data.is_empty() || cfg.mode == AntiDpiMode::Off {
        return vec![data.to_vec()];
    }

    if let Some(sni) = parse_tls_client_hello_sni(data) {
        let sni_mid_payload = sni
            .hostname_offset
            .saturating_sub(5)
            .saturating_add((sni.hostname_len / 2).max(1));

        match cfg.mode {
            AntiDpiMode::Off => vec![data.to_vec()],
            AntiDpiMode::TcpFragment => {
                let cut = (sni.hostname_offset + (sni.hostname_len / 2).max(1))
                    .min(data.len().saturating_sub(1))
                    .max(1);
                vec![data[..cut].to_vec(), data[cut..].to_vec()]
            }
            AntiDpiMode::TlsRecordSplit => split_tls_record_payload(data, sni_mid_payload)
                .unwrap_or_else(|| vec![data.to_vec()]),
            AntiDpiMode::TlsMultiSplit => {
                let p1 = cfg.split_pos.max(1);
                let p2 = sni_mid_payload.saturating_sub(p1).max(1);
                split_tls_record_multi(data, &[p1, p2, 2]).unwrap_or_else(|| vec![data.to_vec()])
            }
            AntiDpiMode::Aggressive => {
                let p1 = cfg.split_pos.max(1);
                let p2 = sni_mid_payload.saturating_sub(p1).max(1);
                split_tls_record_multi(data, &[p1, 2, p2, 1, 2])
                    .unwrap_or_else(|| vec![data.to_vec()])
            }
        }
    } else if cfg.http_host_split && parse_http_host(data).is_some() {
        if let Some(pos) = find_subslice_ascii_nocase(data, b"host:") {
            let cut = (pos + 2).min(data.len().saturating_sub(1)).max(1);
            return vec![data[..cut].to_vec(), data[cut..].to_vec()];
        }
        vec![data.to_vec()]
    } else {
        vec![data.to_vec()]
    }
}

fn find_subslice_ascii_nocase(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    for i in 0..=(haystack.len() - needle.len()) {
        if haystack[i..i + needle.len()].eq_ignore_ascii_case(needle) {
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
    let default_ttl = TtlConfig::default();
    write_initial_with_antidpi_and_ttl(writer, None, false, 64, data, cfg, &default_ttl, true).await
}

#[allow(clippy::too_many_arguments)]
pub async fn write_initial_with_antidpi_and_ttl<W: AsyncWrite + Unpin>(
    writer: &mut W,
    raw_fd: Option<i32>,
    is_v6: bool,
    normal_ttl: u8,
    data: &[u8],
    cfg: &AntiDpiConfig,
    ttl_cfg: &TtlConfig,
    apply_antidpi: bool,
) -> std::io::Result<()> {
    let segments = if apply_antidpi {
        plan_antidpi_segments(data, cfg)
    } else {
        vec![data.to_vec()]
    };

    let first_seg_ttl: Option<u8> = if apply_antidpi && cfg.fake_ttl_enabled && cfg.fake_ttl_value >= 1
    {
        Some(cfg.fake_ttl_value)
    } else if ttl_cfg.split_ttl_enabled && ttl_cfg.split_ttl_first_packet >= 1 {
        Some(ttl_cfg.split_ttl_first_packet)
    } else {
        None
    };

    for (idx, seg) in segments.iter().enumerate() {
        let modified_ttl = if idx == 0 {
            if let (Some(fd), Some(special_ttl)) = (raw_fd, first_seg_ttl) {
                let _ = darwin::set_socket_ttl(fd, is_v6, special_ttl);
                true
            } else {
                false
            }
        } else {
            false
        };

        let write_res = writer.write_all(seg).await;
        let flush_res = if write_res.is_ok() {
            writer.flush().await
        } else {
            Ok(())
        };

        if modified_ttl {
            if let Some(fd) = raw_fd {
                let _ = darwin::set_socket_ttl(fd, is_v6, normal_ttl.max(1));
            }
        }

        write_res?;
        flush_res?;

        if idx + 1 < segments.len() && cfg.split_delay_ms > 0 {
            sleep(Duration::from_millis(cfg.split_delay_ms)).await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_client_hello(sni: &str) -> Vec<u8> {
        let sni_b = sni.as_bytes();
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + sni_b.len()) as u16;
        sni_ext.extend_from_slice(&0x0000u16.to_be_bytes());
        sni_ext.extend_from_slice(&(2 + list_len).to_be_bytes());
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(sni_b.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(sni_b);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0xAA; 32]); // random
        body.push(0x00); // session_id len
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]); // cipher suites
        body.extend_from_slice(&[0x01, 0x00]); // compression
        body.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&sni_ext);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let bl = body.len() as u32;
        hs.extend_from_slice(&[(bl >> 16) as u8, (bl >> 8) as u8, bl as u8]);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn parses_sni_and_splits_tls_record_validly() {
        let hello = sample_client_hello("example.com");
        let parsed = parse_tls_client_hello_sni(&hello).expect("SNI must parse");
        assert_eq!(parsed.hostname, "example.com");

        let cfg = AntiDpiConfig {
            mode: AntiDpiMode::TlsRecordSplit,
            ..Default::default()
        };
        let segs = plan_antidpi_segments(&hello, &cfg);
        assert_eq!(segs.len(), 2);
        assert_eq!(segs[0][0], 0x16);
        assert_eq!(segs[1][0], 0x16);

        let mut reassembled = Vec::new();
        for s in &segs {
            let l = u16::from_be_bytes([s[3], s[4]]) as usize;
            assert_eq!(s.len(), 5 + l);
            reassembled.extend_from_slice(&s[5..]);
        }
        assert_eq!(reassembled, &hello[5..]);
    }
}
