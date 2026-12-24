use anyhow::{anyhow, bail, Context, Result};
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

#[derive(Debug, Clone, Default)]
pub struct EgressResult {
    pub ok: bool,
    pub exit_ip: String,
    pub message: String,
}

pub async fn check_egress_via_socks(
    port: u16,
    auth: Option<&(String, String)>,
    per_attempt_timeout_secs: u64,
) -> EgressResult {
    let endpoints: [(&str, u16, &str); 3] = [
        ("api.ipify.org", 80, "/"),
        ("ip.sb", 80, "/"),
        ("ipinfo.io", 80, "/ip"),
    ];
    let dur = Duration::from_secs(per_attempt_timeout_secs.max(3));
    let mut last_msg = String::from("所有出口检测接口均无响应");
    for (host, hp, path) in endpoints {
        match timeout(dur, fetch_via_socks(port, auth, host, hp, path)).await {
            Ok(Ok(ip)) => {
                return EgressResult {
                    ok: true,
                    exit_ip: ip,
                    message: String::new(),
                };
            }
            Ok(Err(e)) => {
                last_msg = format!(
                    "{host}: {}",
                    e.to_string().chars().take(140).collect::<String>()
                )
            }
            Err(_) => last_msg = format!("{host}: 检测超时 ({}s)", dur.as_secs()),
        }
    }
    EgressResult {
        ok: false,
        exit_ip: String::new(),
        message: last_msg,
    }
}

async fn fetch_via_socks(
    port: u16,
    auth: Option<&(String, String)>,
    domain: &str,
    target_port: u16,
    path: &str,
) -> Result<String> {
    if domain.len() > 255 {
        bail!("domain too long");
    }
    let mut s = TcpStream::connect(("127.0.0.1", port))
        .await
        .context("connect local socks port")?;
    s.set_nodelay(true).ok();
    match auth {
        Some((u, p)) => {
            s.write_all(&[5, 1, 2]).await?;
            let mut r = [0u8; 2];
            s.read_exact(&mut r).await?;
            if r != [5, 2] {
                bail!("socks server rejected user/pass method: {:?}", r);
            }
            if u.len() > 255 || p.len() > 255 {
                bail!("credentials too long");
            }
            let mut req = vec![1u8, u.len() as u8];
            req.extend_from_slice(u.as_bytes());
            req.push(p.len() as u8);
            req.extend_from_slice(p.as_bytes());
            s.write_all(&req).await?;
            let mut ar = [0u8; 2];
            s.read_exact(&mut ar).await?;
            if ar != [1, 0] {
                bail!("socks auth failed");
            }
        }
        None => {
            s.write_all(&[5, 1, 0]).await?;
            let mut r = [0u8; 2];
            s.read_exact(&mut r).await?;
            if r != [5, 0] {
                bail!("socks greeting failed: {:?}", r);
            }
        }
    }
    let mut req = vec![5u8, 1, 0, 3, domain.len() as u8];
    req.extend_from_slice(domain.as_bytes());
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req).await?;
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await?;
    if hdr[1] != 0 {
        bail!("socks connect REP={} (upstream connect failed)", hdr[1]);
    }
    match hdr[3] {
        1 => {
            let mut b = [0u8; 6];
            s.read_exact(&mut b).await?;
        }
        4 => {
            let mut b = [0u8; 18];
            s.read_exact(&mut b).await?;
        }
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l).await?;
            let mut b = vec![0u8; l[0] as usize + 2];
            s.read_exact(&mut b).await?;
        }
        _ => bail!("unexpected socks bound atyp"),
    }
    let http_req = format!("GET {path} HTTP/1.1\r\nHost: {domain}\r\nUser-Agent: aimili-health/3.0\r\nAccept: */*\r\nConnection: close\r\n\r\n");
    s.write_all(http_req.as_bytes()).await?;
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    loop {
        let n = s.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > 262144 {
            break;
        }
    }
    let body_text = extract_http_body(&buf)?;
    extract_ip_from_text(&body_text)
        .map(|ip| ip.to_string())
        .ok_or_else(|| {
            anyhow!(
                "response did not contain a public IP: {:?}",
                body_text.chars().take(120).collect::<String>()
            )
        })
}

pub fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len());
    loop {
        let pos = data
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| anyhow!("chunk header missing CRLF"))?;
        let size_line = std::str::from_utf8(&data[..pos]).context("chunk size utf8")?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_part, 16).context("invalid chunk hex size")?;
        data = &data[pos + 2..];
        if size == 0 {
            return Ok(out);
        }
        if data.len() < size + 2 {
            bail!("incomplete chunk body");
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

pub fn extract_http_body(resp: &[u8]) -> Result<String> {
    let pos = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| anyhow!("HTTP response missing header terminator"))?;
    let headers = String::from_utf8_lossy(&resp[..pos]).to_lowercase();
    let first_line = headers.lines().next().unwrap_or("");
    let status_code: u16 = first_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if !(200..300).contains(&status_code) {
        bail!("HTTP status not 2xx: {status_code}");
    }
    let raw_body = &resp[pos + 4..];
    let body_bytes = if headers.contains("transfer-encoding:") && headers.contains("chunked") {
        decode_chunked(raw_body).unwrap_or_else(|_| raw_body.to_vec())
    } else {
        raw_body.to_vec()
    };
    Ok(String::from_utf8_lossy(&body_bytes).to_string())
}

pub fn extract_ip_from_text(text: &str) -> Option<IpAddr> {
    let t = text.trim();
    if let Ok(ip) = t.parse::<IpAddr>() {
        return Some(ip);
    }
    for token in t.split(|c: char| !(c.is_ascii_digit() || c == '.' || c == ':')) {
        if token.contains('.') {
            if let Ok(v4) = token.parse::<Ipv4Addr>() {
                return Some(IpAddr::V4(v4));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_content_length_and_chunked_parse() {
        let r1 = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n203.0.113.7";
        assert_eq!(
            extract_ip_from_text(&extract_http_body(r1).unwrap())
                .unwrap()
                .to_string(),
            "203.0.113.7"
        );
        let r2 =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nb\r\n203.0.113.8\r\n0\r\n\r\n";
        assert_eq!(extract_http_body(r2).unwrap().trim(), "203.0.113.8");
        assert!(extract_http_body(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").is_err());
    }

    #[test]
    fn extracts_ip_from_html_noise() {
        let text = "<html><body><pre>198.51.100.22</pre></body></html>";
        assert_eq!(
            extract_ip_from_text(text).unwrap().to_string(),
            "198.51.100.22"
        );
    }
}
