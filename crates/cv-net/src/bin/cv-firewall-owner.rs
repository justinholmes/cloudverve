use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args_os().skip(1);
    let socket = args
        .next()
        .ok_or("usage: cv-firewall-owner /absolute/path/to/socket")?;
    if args.next().is_some() {
        return Err("usage: cv-firewall-owner /absolute/path/to/socket".into());
    }
    cv_net::firewall_owner::serve(&PathBuf::from(socket))?;
    Ok(())
}
