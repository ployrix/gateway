//! Images in a security-sensitive place of the documentation are pinned by
//! digest (G-SEC-07): the Docker socket proxy stands between the gateway
//! and a root-equivalent socket.

#[test]
fn the_socket_proxy_is_pinned_by_digest() {
    let doc = include_str!("../../../docs/DOCKER.md");
    let images: Vec<&str> = doc
        .lines()
        .filter_map(|l| l.trim().strip_prefix("image: "))
        .filter(|i| i.contains("docker-socket-proxy"))
        .collect();
    assert!(!images.is_empty(), "DOCKER.md shows the socket proxy");
    for image in images {
        let image = image.split_whitespace().next().unwrap_or_default();
        let (_, digest) = image
            .split_once("@sha256:")
            .unwrap_or_else(|| panic!("{image}: not pinned by digest"));
        // A real digest, or the placeholder the text tells readers to fill in.
        let real = digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit());
        assert!(
            real || digest == "REPLACE-WITH-DIGEST",
            "{image}: not a sha256 digest"
        );
    }
}
