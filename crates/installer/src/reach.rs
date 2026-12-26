//! How whoever runs the installer is connected to this server. A new
//! panel listens on loopback, so what comes next is an SSH tunnel from
//! their own computer: the command for it can be given whole.

use std::io::Read as _;
use std::net::IpAddr;

/// The command, for the reader's own computer, that leads `port` there to
/// the same port of this server's loopback. `to` is what [`login`] found.
#[must_use]
pub fn tunnel(port: u16, to: Option<&str>) -> String {
    let to = to.unwrap_or("<this server>");
    format!("ssh -L {port}:127.0.0.1:{port} {to}")
}

/// What `ssh` takes to come here again (`root@203.0.113.7`), from the
/// connection this program was started over. `None` at the console, and
/// where the address it came in at is only this network's (a cloud's NAT).
#[must_use]
pub fn login() -> Option<String> {
    let own = std::env::vars_os()
        .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
        .collect::<Vec<_>>();
    from_variables(&own).or_else(|| {
        // `sudo` and `su` drop the variables; the shell before them has them.
        let mut pid = std::os::unix::process::parent_id();
        for _ in 0..16 {
            if pid <= 1 {
                break;
            }
            let found = from_variables(&variables(&read(&format!("/proc/{pid}/environ"))?));
            if found.is_some() {
                return found;
            }
            pid = parent(&read(&format!("/proc/{pid}/stat"))?)?;
        }
        None
    })
}

fn read(path: &str) -> Option<String> {
    const MOST: u64 = 1024 * 1024;
    let mut raw = Vec::new();
    let file = std::fs::File::open(path).ok()?;
    file.take(MOST).read_to_end(&mut raw).ok()?;
    Some(String::from_utf8_lossy(&raw).into_owned())
}

/// The variables in a process's `environ`.
fn variables(raw: &str) -> Vec<(String, String)> {
    raw.split('\0')
        .filter_map(|v| v.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

/// The parent in a process's `stat`. (Its name, in parentheses, may hold
/// anything.)
fn parent(stat: &str) -> Option<u32> {
    let after = stat.rsplit_once(')')?.1;
    after.split_whitespace().nth(1)?.parse().ok()
}

fn from_variables(all: &[(String, String)]) -> Option<String> {
    let get = |name: &str| all.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str());
    // "client-address client-port server-address server-port"
    let connection: Vec<&str> = get("SSH_CONNECTION")?.split(' ').collect();
    let [client, _, server, port] = connection.as_slice() else {
        return None;
    };
    let address = |a: &str| a.parse::<IpAddr>().ok().map(|a| a.to_canonical());
    let (client, server) = (address(client)?, address(server)?);
    if inside(server) && !inside(client) {
        return None;
    }
    // Who logged in, not who they became.
    let user = ["SUDO_USER", "LOGNAME", "USER"]
        .iter()
        .find_map(|name| get(name).filter(|user| plain(user)))?;
    let port = match port.parse::<u16>().ok()? {
        22 => String::new(),
        port => format!("-p {port} "),
    };
    Some(format!("{port}{user}@{server}"))
}

/// A user name that a shell takes as one word.
fn plain(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 64
        && !user.starts_with('-')
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// An address that only its own network reaches.
fn inside(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(a) => {
            // 100.64.0.0/10: a provider's own, and private networks over it.
            let [first, second, ..] = a.octets();
            let shared = first == 100 && second & 0b1100_0000 == 64;
            a.is_private() || a.is_loopback() || a.is_link_local() || shared
        }
        IpAddr::V6(a) => a.is_loopback() || a.is_unique_local() || a.is_unicast_link_local(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(all: &[(&str, &str)]) -> Option<String> {
        let all = all.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned()));
        from_variables(&all.collect::<Vec<_>>())
    }

    #[test]
    fn the_way_in_is_the_way_back() {
        let on = |connection| of(&[("USER", "root"), ("SSH_CONNECTION", connection)]);
        assert_eq!(
            on("198.51.100.9 50000 203.0.113.7 22").as_deref(),
            Some("root@203.0.113.7")
        );
        assert_eq!(
            on("198.51.100.9 50000 203.0.113.7 2222").as_deref(),
            Some("-p 2222 root@203.0.113.7")
        );
        assert_eq!(
            on("2001:db8::9 50000 2001:db8::7 22").as_deref(),
            Some("root@2001:db8::7")
        );
        assert_eq!(
            on("::ffff:198.51.100.9 50000 ::ffff:203.0.113.7 22").as_deref(),
            Some("root@203.0.113.7")
        );
        // On one network the inner address is right, from outside it is not.
        assert_eq!(
            on("192.168.1.9 50000 192.168.1.7 22").as_deref(),
            Some("root@192.168.1.7")
        );
        assert_eq!(
            on("100.101.1.9 1 100.101.1.7 22").as_deref(),
            Some("root@100.101.1.7")
        );
        assert_eq!(on("198.51.100.9 50000 172.31.4.7 22"), None);
        for broken in [
            "",
            "198.51.100.9 50000 203.0.113.7",
            "a b c d",
            "1.1.1.1 1 2.2.2.2 x",
        ] {
            assert_eq!(on(broken), None, "{broken}");
        }
        assert_eq!(of(&[("USER", "root")]), None);
    }

    #[test]
    fn it_names_who_logged_in_and_nothing_a_shell_would_read() {
        let connection = ("SSH_CONNECTION", "198.51.100.9 50000 203.0.113.7 22");
        let sudo = [connection, ("USER", "root"), ("SUDO_USER", "ops")];
        assert_eq!(of(&sudo).as_deref(), Some("ops@203.0.113.7"));
        for odd in ["a b", "$(reboot)", "-oProxyCommand=x", "a;b", ""] {
            assert_eq!(of(&[connection, ("USER", odd)]), None, "{odd}");
        }
        assert_eq!(
            tunnel(9443, None),
            "ssh -L 9443:127.0.0.1:9443 <this server>"
        );
        assert_eq!(
            tunnel(9443, of(&sudo).as_deref()),
            "ssh -L 9443:127.0.0.1:9443 ops@203.0.113.7"
        );
    }

    #[test]
    fn a_process_names_its_variables_and_parent() {
        let raw = "USER=ops\0SSH_CONNECTION=198.51.100.9 1 203.0.113.7 22\0odd\0";
        assert_eq!(
            from_variables(&variables(raw)).as_deref(),
            Some("ops@203.0.113.7")
        );
        assert_eq!(parent("4242 (a) b (c)) S 17 4242 4242 0"), Some(17));
        assert_eq!(parent("4242 (sh"), None);
    }
}
