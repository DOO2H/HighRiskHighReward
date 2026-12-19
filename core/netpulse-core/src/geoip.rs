use serde::{Deserialize, Serialize};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeoInfo {
    pub country_code: String,
    pub country_ar: String,
    pub org: String,
    pub asn: u32,
}

#[derive(Debug, Clone)]
struct CidrEntry {
    net: u32,
    mask: u32,
    info: GeoInfo,
}

#[derive(Debug, Clone)]
pub struct GeoDb {
    entries: Vec<CidrEntry>,
}

impl Default for GeoDb {
    fn default() -> Self {
        Self::new()
    }
}

impl GeoDb {
    pub fn new() -> Self {
        let mut db = Self {
            entries: Vec::new(),
        };
        let seeds: &[(&str, &str, &str, &str, u32)] = &[
            ("1.1.1.0/24", "US", "الولايات المتحدة", "Cloudflare", 13335),
            ("1.0.0.0/24", "US", "الولايات المتحدة", "Cloudflare", 13335),
            ("104.16.0.0/12", "US", "الولايات المتحدة", "Cloudflare CDN", 13335),
            ("172.64.0.0/13", "US", "الولايات المتحدة", "Cloudflare CDN", 13335),
            ("8.8.8.0/24", "US", "الولايات المتحدة", "Google DNS", 15169),
            ("8.8.4.0/24", "US", "الولايات المتحدة", "Google DNS", 15169),
            ("142.250.0.0/15", "US", "الولايات المتحدة", "Google / YouTube", 15169),
            ("172.217.0.0/16", "US", "الولايات المتحدة", "Google / YouTube", 15169),
            ("216.58.192.0/19", "US", "الولايات المتحدة", "Google", 15169),
            ("17.0.0.0/8", "US", "الولايات المتحدة", "Apple Inc.", 714),
            ("157.240.0.0/16", "US", "الولايات المتحدة", "Meta / WhatsApp", 32934),
            ("31.13.64.0/18", "IE", "أيرلندا", "Meta / Instagram", 32934),
            ("13.107.0.0/16", "US", "الولايات المتحدة", "Microsoft", 8075),
            ("20.0.0.0/11", "US", "الولايات المتحدة", "Microsoft Azure", 8075),
            ("52.0.0.0/11", "US", "الولايات المتحدة", "Amazon AWS", 16509),
            ("54.0.0.0/11", "US", "الولايات المتحدة", "Amazon AWS", 16509),
            ("151.101.0.0/16", "US", "الولايات المتحدة", "Fastly CDN", 54113),
            ("23.32.0.0/11", "NL", "هولندا", "Akamai CDN", 20940),
            ("149.154.160.0/20", "NL", "هولندا", "Telegram", 62041),
            ("91.108.4.0/22", "NL", "هولندا", "Telegram", 62041),
            ("2.88.0.0/14", "SA", "السعودية", "STC", 25019),
            ("5.41.0.0/16", "SA", "السعودية", "STC", 25019),
            ("37.104.0.0/14", "SA", "السعودية", "Mobily", 35819),
            ("51.36.0.0/14", "SA", "السعودية", "Zain KSA", 43766),
            ("15.184.0.0/15", "BH", "البحرين", "AWS Middle East", 16509),
            ("185.199.108.0/22", "US", "الولايات المتحدة", "GitHub", 36459),
            ("140.82.112.0/20", "US", "الولايات المتحدة", "GitHub", 36459),
        ];
        for (cidr, cc, ar, org, asn) in seeds {
            db.insert_cidr(cidr, cc, ar, org, *asn);
        }
        let custom = Path::new("/var/jb/etc/netpulse/geoip.csv");
        if custom.exists() {
            let _ = db.load_csv(custom);
        }
        db
    }

    pub fn insert_cidr(&mut self, cidr: &str, cc: &str, country_ar: &str, org: &str, asn: u32) {
        if let Some((ip_s, prefix_s)) = cidr.split_once('/') {
            if let (Ok(ip), Ok(prefix)) = (ip_s.parse::<Ipv4Addr>(), prefix_s.parse::<u32>()) {
                if prefix <= 32 {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        !0u32 << (32 - prefix)
                    };
                    let net = u32::from(ip) & mask;
                    self.entries.push(CidrEntry {
                        net,
                        mask,
                        info: GeoInfo {
                            country_code: cc.to_string(),
                            country_ar: country_ar.to_string(),
                            org: org.to_string(),
                            asn,
                        },
                    });
                }
            }
        }
    }

    pub fn load_csv(&mut self, path: &Path) -> Result<usize, String> {
        let text = fs::read_to_string(path).map_err(|e| e.to_string())?;
        let mut count = 0usize;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = trimmed.split(',').collect();
            if parts.len() >= 5 {
                let asn = parts[4].trim().parse::<u32>().unwrap_or(0);
                self.insert_cidr(
                    parts[0].trim(),
                    parts[1].trim(),
                    parts[2].trim(),
                    parts[3].trim(),
                    asn,
                );
                count += 1;
            }
        }
        Ok(count)
    }

    pub fn lookup(&self, ip_str: &str) -> GeoInfo {
        let Ok(ip) = ip_str.parse::<IpAddr>() else {
            return GeoInfo {
                country_code: "ZZ".to_string(),
                country_ar: "غير معروف".to_string(),
                org: "Unknown".to_string(),
                asn: 0,
            };
        };

        match ip {
            IpAddr::V4(v4) => {
                if v4.is_private() || v4.is_loopback() || v4.is_link_local() {
                    return GeoInfo {
                        country_code: "LAN".to_string(),
                        country_ar: "شبكة محلية".to_string(),
                        org: "Local / Hotspot".to_string(),
                        asn: 0,
                    };
                }
                let val = u32::from(v4);
                let mut best: Option<(&CidrEntry, u32)> = None;
                for e in &self.entries {
                    if (val & e.mask) == e.net {
                        let bits = e.mask.count_ones();
                        if best.map(|(_, b)| bits > b).unwrap_or(true) {
                            best = Some((e, bits));
                        }
                    }
                }
                if let Some((entry, _)) = best {
                    return entry.info.clone();
                }
                GeoInfo {
                    country_code: "INTL".to_string(),
                    country_ar: "خارجي".to_string(),
                    org: "External Server".to_string(),
                    asn: 0,
                }
            }
            IpAddr::V6(v6) => {
                if v6.is_loopback() || v6.is_unicast_link_local() {
                    GeoInfo {
                        country_code: "LAN".to_string(),
                        country_ar: "شبكة محلية IPv6".to_string(),
                        org: "Local IPv6".to_string(),
                        asn: 0,
                    }
                } else {
                    GeoInfo {
                        country_code: "V6".to_string(),
                        country_ar: "خادم IPv6".to_string(),
                        org: "IPv6 Network".to_string(),
                        asn: 0,
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_builtin_and_private_ips() {
        let db = GeoDb::new();
        assert_eq!(db.lookup("1.1.1.1").org, "Cloudflare");
        assert_eq!(db.lookup("172.20.10.2").country_code, "LAN");
        assert_eq!(db.lookup("17.57.144.2").country_code, "US");
    }
}
