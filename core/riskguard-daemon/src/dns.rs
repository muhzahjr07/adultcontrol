use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use riskguard_core::RiskGuardEngine;
use tokio::net::UdpSocket;
use tracing::{debug, info, warn};

/// Parsed minimal RFC-1035 DNS question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub id: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end_offset: usize,
}

pub fn parse_dns_question(packet: &[u8]) -> Option<DnsQuestion> {
    if packet.len() < 12 {
        return None;
    }
    let id = u16::from_be_bytes([packet[0], packet[1]]);
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }

    let mut pos = 12usize;
    let mut labels = Vec::new();
    loop {
        if pos >= packet.len() {
            return None;
        }
        let len = packet[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len > 63 || pos + len > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[pos..pos + len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        pos += len;
    }

    if pos + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
    let qclass = u16::from_be_bytes([packet[pos + 2], packet[pos + 3]]);
    let question_end_offset = pos + 4;

    Some(DnsQuestion {
        id,
        qname: labels.join("."),
        qtype,
        qclass,
        question_end_offset,
    })
}

/// Builds a blocked DNS response (0.0.0.0 for A, :: for AAAA, NXDOMAIN otherwise).
pub fn build_blocked_response(query: &[u8], question: &DnsQuestion) -> Vec<u8> {
    let mut resp = Vec::with_capacity(question.question_end_offset + 32);
    // Header (12 bytes)
    resp.extend_from_slice(&question.id.to_be_bytes());
    let is_a_or_aaaa = question.qtype == 1 || question.qtype == 28;
    // QR=1, AA=0, TC=0, RD=1, RA=1, RCODE=0 (NOERROR) for 0.0.0.0/:: or 3 (NXDOMAIN)
    let flags: u16 = if is_a_or_aaaa { 0x8180 } else { 0x8183 };
    resp.extend_from_slice(&flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    let ancount: u16 = if is_a_or_aaaa { 1 } else { 0 };
    resp.extend_from_slice(&ancount.to_be_bytes()); // ANCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    // Copy original question section
    resp.extend_from_slice(&query[12..question.question_end_offset]);

    if question.qtype == 1 {
        // Answer: pointer to name at offset 12 (0xC00C), TYPE=A(1), CLASS=IN(1), TTL=60, RDLEN=4, 0.0.0.0
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&4u16.to_be_bytes());
        resp.extend_from_slice(&[0, 0, 0, 0]);
    } else if question.qtype == 28 {
        // Answer: TYPE=AAAA(28), CLASS=IN(1), TTL=60, RDLEN=16, ::
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&28u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&60u32.to_be_bytes());
        resp.extend_from_slice(&16u16.to_be_bytes());
        resp.extend_from_slice(&[0u8; 16]);
    }
    resp
}

/// Builds a CNAME redirect response pointing `question.qname` to `cname_target` (for SafeSearch).
pub fn build_cname_response(query: &[u8], question: &DnsQuestion, cname_target: &str) -> Vec<u8> {
    let mut rdata = Vec::new();
    for label in cname_target.trim_end_matches('.').split('.') {
        let bytes = label.as_bytes();
        rdata.push(bytes.len() as u8);
        rdata.extend_from_slice(bytes);
    }
    rdata.push(0);

    let mut resp = Vec::with_capacity(question.question_end_offset + 16 + rdata.len());
    resp.extend_from_slice(&question.id.to_be_bytes());
    resp.extend_from_slice(&0x8180u16.to_be_bytes()); // Standard response, NOERROR
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    resp.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT = 1
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());

    resp.extend_from_slice(&query[12..question.question_end_offset]);

    resp.extend_from_slice(&[0xC0, 0x0C]); // Name pointer
    resp.extend_from_slice(&5u16.to_be_bytes()); // TYPE = CNAME
    resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS = IN
    resp.extend_from_slice(&300u32.to_be_bytes()); // TTL = 300s
    resp.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    resp.extend_from_slice(&rdata);
    resp
}

/// Runs the local UDP DNS filtering proxy.
pub async fn run_dns_server(
    bind_addr: SocketAddr,
    upstream_addr: SocketAddr,
    engine: Arc<Mutex<RiskGuardEngine>>,
) -> std::io::Result<()> {
    let socket = Arc::new(UdpSocket::bind(bind_addr).await?);
    info!("RiskGuard DNS filter listening on {bind_addr} (upstream: {upstream_addr})");

    let mut buf = vec![0u8; 4096];
    loop {
        let (len, peer) = socket.recv_from(&mut buf).await?;
        let packet = buf[..len].to_vec();
        let sock = Arc::clone(&socket);
        let eng = Arc::clone(&engine);

        tokio::spawn(async move {
            let Some(question) = parse_dns_question(&packet) else {
                return;
            };

            let decision = {
                let guard = eng.lock().unwrap();
                guard.check_site(&question.qname, Utc::now())
            };

            match decision {
                Ok(dec) if !dec.allowed => {
                    debug!(
                        "DNS BLOCKED {} (reason={:?}, rule={:?})",
                        question.qname, dec.reason, dec.matched_rule
                    );
                    let resp = build_blocked_response(&packet, &question);
                    let _ = sock.send_to(&resp, peer).await;
                }
                Ok(dec) if dec.safesearch_redirect.is_some() => {
                    let target = dec.safesearch_redirect.unwrap();
                    debug!("DNS SAFESEARCH {} -> {}", question.qname, target);
                    let resp = build_cname_response(&packet, &question, &target);
                    let _ = sock.send_to(&resp, peer).await;
                }
                Ok(_) => {
                    // Forward allowed query upstream
                    if let Ok(upstream_sock) = UdpSocket::bind("0.0.0.0:0").await {
                        if upstream_sock.send_to(&packet, upstream_addr).await.is_ok() {
                            let mut up_buf = vec![0u8; 4096];
                            let res = tokio::time::timeout(
                                std::time::Duration::from_secs(3),
                                upstream_sock.recv_from(&mut up_buf),
                            )
                            .await;
                            if let Ok(Ok((up_len, _))) = res {
                                let _ = sock.send_to(&up_buf[..up_len], peer).await;
                            }
                        }
                    }
                }
                Err(e) => {
                    warn!("DNS evaluation error for {}: {e}", question.qname);
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_query(id: u16, domain: &str, qtype: u16) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(&id.to_be_bytes());
        p.extend_from_slice(&0x0100u16.to_be_bytes()); // standard recursive query
        p.extend_from_slice(&1u16.to_be_bytes()); // qdcount=1
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        p.extend_from_slice(&0u16.to_be_bytes());
        for label in domain.split('.') {
            p.push(label.len() as u8);
            p.extend_from_slice(label.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&qtype.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes()); // IN
        p
    }

    #[test]
    fn parses_dns_query_and_builds_blocked_and_safesearch_packets() {
        let query = build_query(0x1234, "www.pornhub.com", 1);
        let q = parse_dns_question(&query).unwrap();
        assert_eq!(q.id, 0x1234);
        assert_eq!(q.qname, "www.pornhub.com");
        assert_eq!(q.qtype, 1);

        let blocked = build_blocked_response(&query, &q);
        assert_eq!(&blocked[0..2], &[0x12, 0x34]);
        assert_eq!(&blocked[blocked.len() - 4..], &[0, 0, 0, 0]);

        let g_query = build_query(0x5555, "www.google.com", 1);
        let gq = parse_dns_question(&g_query).unwrap();
        let ss = build_cname_response(&g_query, &gq, "forcesafesearch.google.com");
        assert_eq!(&ss[0..2], &[0x55, 0x55]);
        assert!(ss.windows(15).any(|w| w == b"forcesafesearch"));
    }

    #[tokio::test]
    async fn live_udp_dns_server_blocks_adult_and_redirects_safesearch() {
        let engine = Arc::new(Mutex::new(
            RiskGuardEngine::open_in_memory(b"dns-test-key-32-bytes-long-0000!".to_vec()).unwrap(),
        ));
        let probe = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = probe.local_addr().unwrap();
        drop(probe);

        let eng_clone = Arc::clone(&engine);
        let handle = tokio::spawn(async move {
            let _ = run_dns_server(addr, "127.0.0.1:9".parse().unwrap(), eng_clone).await;
        });

        tokio::time::sleep(std::time::Duration::from_millis(80)).await;

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        // 1. Blocked adult domain returns 0.0.0.0
        let adult_q = build_query(0xABCD, "pornhub.com", 1);
        client.send_to(&adult_q, addr).await.unwrap();
        let mut buf = [0u8; 512];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf[0..2], &[0xAB, 0xCD]);
        assert_eq!(&buf[n - 4..n], &[0, 0, 0, 0]);

        // 2. SafeSearch domain returns CNAME forcesafesearch.google.com
        let google_q = build_query(0xBEEF, "www.google.com", 1);
        client.send_to(&google_q, addr).await.unwrap();
        let (n2, _) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            client.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf[0..2], &[0xBE, 0xEF]);
        assert!(buf[..n2].windows(15).any(|w| w == b"forcesafesearch"));

        handle.abort();
    }
}
