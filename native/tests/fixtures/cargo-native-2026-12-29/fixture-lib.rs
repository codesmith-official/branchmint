#[test]
fn dependency_smoke() {
 use base64::Engine;
 assert_eq!(base64::engine::general_purpose::STANDARD.encode(b"BranchMint"), "QnJhbmNoTWludA==");
 assert_eq!(itoa::Buffer::new().format(42), "42");
}
