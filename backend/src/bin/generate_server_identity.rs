use p256::ecdsa::SigningKey;
use rand_core::OsRng;
use serein_core::server_identity::ServerIdentityCertificate;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};
use uuid::Uuid;
use zeroize::Zeroizing;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os();
    let _program = args.next();
    let directory = args
        .next()
        .map(PathBuf::from)
        .ok_or("usage: generate_server_identity <new-private-directory>")?;
    if args.next().is_some() {
        return Err("usage: generate_server_identity <new-private-directory>".into());
    }
    fs::create_dir(&directory)?;
    set_dir_permissions(&directory)?;
    for name in ["identity.cert", "identity-private.key"] {
        if directory.join(name).exists() {
            return Err(format!("refusing to overwrite {}", directory.join(name).display()).into());
        }
    }
    let recovery_key = SigningKey::random(&mut OsRng);
    let identity_key = SigningKey::random(&mut OsRng);
    let mut identity_private = Zeroizing::new([0u8; 32]);
    identity_private.copy_from_slice(identity_key.to_bytes().as_slice());
    let identity_public: [u8; 65] = identity_key
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .try_into()?;
    let server_id = *Uuid::new_v4().as_bytes();
    let certificate =
        ServerIdentityCertificate::issue(server_id, 1, identity_public, &recovery_key)?;
    write_file(
        &directory.join("identity-private.key"),
        &identity_private[..],
        true,
    )?;
    write_file(
        &directory.join("identity.cert"),
        &certificate.encode()?,
        false,
    )?;

    let mut recovery_hex = String::with_capacity(64);
    for byte in recovery_key.to_bytes() {
        use std::fmt::Write as _;
        write!(&mut recovery_hex, "{byte:02x}")?;
    }
    println!("Server ID: {}", Uuid::from_bytes(server_id));
    println!("Certificate: {}/identity.cert", directory.display());
    println!(
        "Identity private key: {}/identity-private.key",
        directory.display()
    );
    println!(
        "OFFLINE RECOVERY PRIVATE KEY (save securely, then clear this output): {recovery_hex}"
    );
    eprintln!("Protect this directory with OS permissions, exclude it from source archives and logs, and back it up securely. Do not place the recovery key on the serving host.");
    Ok(())
}

fn write_file(path: &Path, bytes: &[u8], private: bool) -> Result<(), Box<dyn std::error::Error>> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(if private { 0o600 } else { 0o644 });
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}
fn set_dir_permissions(path: &Path) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        return Err("server identity provisioning currently requires a Unix-like host with private file permissions".into());
    }
    Ok(())
}
