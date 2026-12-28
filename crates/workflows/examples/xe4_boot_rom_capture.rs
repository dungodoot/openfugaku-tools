//! Save the boot ROM of an X-E4 2.01 in service mode, reading only.
//!
//! xe4_boot_rom_capture NEW_FILE [--device BUS-PORTS]
//!
//! The camera must be connected in service mode with nothing else using its
//! USB connection. The capture:
//!
//! 1. requires the X-E4 product name and internal version;
//! 2. opens the RAM debug gate (configuration RAM byte 0xf7) when it is
//!    closed, because reading camera memory needs it, and closes it again on
//!    every exit;
//! 3. before reading anything else, requires the stock code the catalog's bulk
//!    checks hash;
//! 4. reads the 32 KiB ROM window at 0xfff00000 and writes it to NEW_FILE only
//!    when its SHA-256 is the one `catalog/firmware/xe4/2.01/rom-start` records.
//!
//! The only write to the camera is the RAM debug gate. The ROM is the camera
//! maker's code: keep the file private, as the firmware library does.
use fujimod_catalog::ReferenceCatalog;
use fujimod_catalog_bulk::FirmwareBulk;
use fujimod_usb::{
    connection::{self, Connection, DeviceFilter, TransferOptions},
    ff80::{
        Session, SessionState,
        commands::{
            configuration::ConfigurationView,
            info::InfoSelector,
            memory::{Address, DebugMemoryLimits, MemoryRange},
        },
    },
    operations::{configuration, memory::read_range},
};
use sha2::{Digest, Sha256};
use std::{num::NonZeroU32, time::Duration};

const FIRMWARE_ID: &str = "xe4-201";
const DEBUG_GATE: u32 = 0xf7;
const ROM: u32 = 0xfff0_0000;
const ROM_BYTES: u32 = 0x8000;
/// `boot_rom.sha256` of the X-E4 2.01 ROM start record.
const ROM_SHA256: &str = "2a8b69986dd3fad0b73808c44e0834fa95c7b4e4f84e6c8664d4b0a82f7b24a4";

fn main() {
    if let Err(error) = futures_lite::future::block_on(run()) {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

type Failure = Box<dyn std::error::Error>;

async fn run() -> Result<(), Failure> {
    let usage = "usage: xe4_boot_rom_capture NEW_FILE [--device BUS-PORTS]";
    let mut args = std::env::args().skip(1);
    let output = std::path::PathBuf::from(args.next().ok_or(usage)?);
    let mut device_key = None;
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--device" => device_key = Some(args.next().ok_or("--device needs BUS-PORTS")?),
            _ => return Err(usage.into()),
        }
    }
    if output.exists() {
        return Err(format!("{} exists; nothing read", output.display()).into());
    }
    let selected = ReferenceCatalog::bundled()?.resolve_firmware(FIRMWARE_ID)?;
    let bulk = selected
        .bulk
        .ok_or("the catalog has no X-E4 2.01 bulk facts")?;
    let devices: Vec<_> = connection::discover(DeviceFilter::Diagnostic)
        .await?
        .into_iter()
        .filter(|d| {
            device_key.as_ref().is_none_or(|key| {
                let ports: String = d.port_chain().iter().map(|p| format!("{p:02x}")).collect();
                *key == format!("{}-{ports}", d.bus_id())
            })
        })
        .collect();
    if devices.len() != 1 {
        return Err(format!(
            "expected one camera in service mode (USB 04cb:ff80), found {}",
            devices.len()
        )
        .into());
    }
    let interfaces = connection::interfaces(&devices[0]).await?;
    if interfaces.len() != 1 {
        return Err("expected one diagnostic interface".into());
    }
    let connection = Connection::open(
        &devices[0],
        interfaces[0],
        TransferOptions {
            timeout: Duration::from_secs(10),
            max_reply_bytes: NonZeroU32::new(1 << 20).unwrap(),
        },
    )
    .await?;
    connection.set_tool("X-E4 boot ROM capture".into());
    let mut session = connection.begin_session(None).await?;
    let limits = DebugMemoryLimits {
        read: NonZeroU32::new(256).unwrap(),
        write: NonZeroU32::new(1).unwrap(),
    };
    let page = NonZeroU32::new(256).unwrap();

    check_camera(&mut session, &bulk).await?;
    let gate =
        configuration::read_byte(&mut session, ConfigurationView::Ram, DEBUG_GATE, page).await?;
    if gate > 1 {
        return Err(format!("unexpected debug gate value {gate}; nothing written").into());
    }
    if gate == 0 {
        configuration::write_byte_verified(
            &mut session,
            ConfigurationView::Ram,
            DEBUG_GATE,
            1,
            page,
        )
        .await?;
        println!("debug gate: opened for the capture");
    } else {
        println!("debug gate: already open");
    }
    let outcome = capture(&mut session, &bulk, limits, &output).await;
    let restored = if gate == 0 {
        restore_gate(&mut session, page).await
    } else {
        Ok(())
    };
    let closed = if session.state() == SessionState::Ready {
        session.close().await.map(|_| ()).map_err(|e| e.to_string())
    } else {
        Err("session completion unknown; close withheld".into())
    };
    outcome?;
    restored?;
    closed?;
    println!("done: the camera stays in service mode");
    Ok(())
}

async fn check_camera(session: &mut Session, bulk: &FirmwareBulk) -> Result<(), Failure> {
    let product = session.device_info(InfoSelector::Product).await?.text;
    let version = session
        .device_info(InfoSelector::InternalVersion)
        .await?
        .text;
    println!(
        "camera: {} (internal version {})",
        product.trim(),
        version.trim()
    );
    if product.trim() != bulk.product || version.trim() != bulk.internal_version {
        return Err(format!(
            "this capture is for {} internal version {} (X-E4 2.01)",
            bulk.product, bulk.internal_version
        )
        .into());
    }
    Ok(())
}

async fn restore_gate(session: &mut Session, page: NonZeroU32) -> Result<(), Failure> {
    if session.state() != SessionState::Ready {
        return Err("completion unknown; debug gate left for the battery pull to close".into());
    }
    let current =
        configuration::read_byte(session, ConfigurationView::Ram, DEBUG_GATE, page).await?;
    if current == 1 {
        configuration::write_byte_verified(session, ConfigurationView::Ram, DEBUG_GATE, 0, page)
            .await?;
        println!("debug gate: closed again");
    } else {
        println!("debug gate: changed to {current} by something else; left as is");
    }
    Ok(())
}

async fn read(
    session: &mut Session,
    address: u32,
    size: u32,
    limits: DebugMemoryLimits,
) -> Result<Vec<u8>, Failure> {
    let range = MemoryRange::new(Address(address), NonZeroU32::new(size).ok_or("empty read")?)?;
    Ok(read_range(session, range, limits).await?)
}

async fn capture(
    session: &mut Session,
    bulk: &FirmwareBulk,
    limits: DebugMemoryLimits,
    output: &std::path::Path,
) -> Result<(), Failure> {
    for check in &bulk.code_checks {
        let address = u32::try_from(check.address | bulk.code_alias)?;
        let size = u32::try_from(check.size)?;
        let bytes = read(session, address, size, limits).await?;
        if format!("{:x}", Sha256::digest(&bytes)) != check.sha256 {
            return Err(format!("{} at {address:#010x} is not stock; stopping", check.name).into());
        }
    }
    println!("stock code: {} checks match", bulk.code_checks.len());
    let rom = read(session, ROM, ROM_BYTES, limits).await?;
    let hash = format!("{:x}", Sha256::digest(&rom));
    if hash != ROM_SHA256 {
        return Err(format!(
            "the {ROM_BYTES}-byte window at {ROM:#010x} hashes {hash}, not the recorded \
             {ROM_SHA256}; nothing saved"
        )
        .into());
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)
        .and_then(|mut file| std::io::Write::write_all(&mut file, &rom))?;
    println!(
        "boot ROM: {ROM_BYTES} bytes at {ROM:#010x} match the recorded SHA-256; saved {}",
        output.display()
    );
    Ok(())
}
