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
    let current_directory = args.next().map(PathBuf::from).ok_or(
        "usage: rotate_server_identity <current-identity-directory> <offline-recovery-key-file> <new-identity-directory>",
    )?;
    let recovery_file = args.next().map(PathBuf::from).ok_or(
        "usage: rotate_server_identity <current-identity-directory> <offline-recovery-key-file> <new-identity-directory>",
    )?;
    let output_directory = args.next().map(PathBuf::from).ok_or(
        "usage: rotate_server_identity <current-identity-directory> <offline-recovery-key-file> <new-identity-directory>",
    )?;
    if args.next().is_some() {
        return Err("usage: rotate_server_identity <current-identity-directory> <offline-recovery-key-file> <new-identity-directory>".into());
    }

    let certificate_wire = fs::read(current_directory.join("identity.cert"))?;
    let current = ServerIdentityCertificate::decode(&certificate_wire)?;
    let mut pin = current.pin_after_authenticated_bootstrap()?;
    let recovery_text = Zeroizing::new(fs::read_to_string(recovery_file)?);
    let recovery_bytes = Zeroizing::new(decode_hex(recovery_text.trim())?);
    let recovery_secret: [u8; 32] = recovery_bytes.as_slice().try_into().map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "recovery key must be exactly 32 bytes",
        )
    })?;
    let recovery_secret = Zeroizing::new(recovery_secret);
    let recovery_key = SigningKey::from_bytes((&*recovery_secret).into())?;
    let recovery_public = recovery_key.verifying_key().to_encoded_point(false);
    if recovery_public.as_bytes() != current.recovery_public_key() {
        return Err("offline recovery key does not match the current server identity".into());
    }
    let generation = current
        .generation()
        .checked_add(1)
        .ok_or("server identity generation is exhausted")?;
    let identity_key = SigningKey::random(&mut OsRng);
    let identity_private =
        Zeroizing::new(<[u8; 32]>::try_from(identity_key.to_bytes().as_slice())?);
    let identity_public: [u8; 65] = identity_key
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .try_into()?;
    let certificate = ServerIdentityCertificate::issue(
        *current.server_id(),
        generation,
        identity_public,
        &recovery_key,
    )?;
    certificate.verify_update(&mut pin)?;

    fs::create_dir(&output_directory)?;
    set_dir_permissions(&output_directory)?;
    write_file(
        &output_directory.join("identity-private.key"),
        &identity_private[..],
        true,
    )?;
    write_file(
        &output_directory.join("identity.cert"),
        &certificate.encode()?,
        false,
    )?;
    println!("Server ID: {}", Uuid::from_bytes(*current.server_id()));
    println!("Identity generation: {generation}");
    println!(
        "New serving identity bundle: {}",
        output_directory.display()
    );
    eprintln!("Keep the recovery key file offline. Transfer only the new identity.cert and identity-private.key to the server using your normal secure deployment process; replace the pair atomically and retain the old bundle until the new deployment is verified.");
    Ok(())
}

fn decode_hex(value: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    if value.len() != 64 || !value.is_ascii() || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(
            "offline recovery key file must contain exactly 64 hexadecimal characters".into(),
        );
    }
    let mut bytes = Vec::with_capacity(32);
    for pair in value.as_bytes().chunks_exact(2) {
        let digit = |b: u8| match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => 0,
        };
        bytes.push((digit(pair[0]) << 4) | digit(pair[1]));
    }
    Ok(bytes)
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
        return Err("server identity rotation currently requires a Unix-like host with private file permissions".into());
    }
    Ok(())
}
