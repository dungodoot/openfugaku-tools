//! Watch the controls an X-E4 2.01 in service mode reads, reading only.
//!
//! xe4_control_watch SECONDS LOG.jsonl [--stop FILE] [--device BUS-PORTS]
//!
//! With --stop, the watch also ends as soon as FILE exists.
//!
//! The camera must be connected in service mode with nothing else using its
//! USB connection. The watch:
//!
//! 1. requires the X-E4 product name and internal version;
//! 2. opens the RAM debug gate (configuration RAM byte 0xf7) when it is
//!    closed, as the X-E4 stock flash backup does, because reading camera
//!    memory needs it, and closes it again on every exit;
//! 3. before reading anything else, requires the stock code the catalog's bulk
//!    checks hash, then requires the scanner table to hold the X-E4 2.01
//!    records, and stops otherwise;
//! 4. reads the camera's own control calibration words once, through the
//!    pointer at 0x0173a9a0, and logs each ADC row's two words;
//! 5. for SECONDS, reads the twelve control ADC samples (0x01715250) and the
//!    75 scanner rows (0x016b1908, 32 bytes each, settled state at +0x19),
//!    and logs a line whenever the asserted rows change or a sample moves by
//!    more than a few counts.
//!
//! The only write is the RAM debug gate. Nothing is stored and no code is
//! uploaded.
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
use std::{
    io::Write,
    num::NonZeroU32,
    time::{Duration, Instant},
};

const FIRMWARE_ID: &str = "xe4-201";
const DEBUG_GATE: u32 = 0xf7;
const SAMPLES: u32 = 0x0171_5250;
const SAMPLE_COUNT: usize = 12;
const ROWS: u32 = 0x016b_1908;
const ROW_COUNT: usize = 75;
const ROW_BYTES: usize = 32;
const CALIBRATION_POINTER: u32 = 0x0173_a9a0;
const CALIBRATION_FIRST: u32 = 13952;
const CALIBRATION_BYTES: u32 = 448;
const SAMPLE_STEP: i32 = 12;

fn main() {
    if let Err(error) = futures_lite::future::block_on(run()) {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

type Failure = Box<dyn std::error::Error>;

async fn run() -> Result<(), Failure> {
    let usage = "usage: xe4_control_watch SECONDS LOG.jsonl [--stop FILE] [--device BUS-PORTS]";
    let mut args = std::env::args().skip(1);
    let seconds: f64 = args.next().ok_or(usage)?.parse()?;
    let log_path = args.next().ok_or(usage)?;
    let mut device_key = None;
    let mut stop = None;
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--device" => device_key = Some(args.next().ok_or("--device needs BUS-PORTS")?),
            "--stop" => {
                stop = Some(std::path::PathBuf::from(
                    args.next().ok_or("--stop needs FILE")?,
                ))
            }
            _ => return Err(usage.into()),
        }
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
    connection.set_tool("X-E4 control watch".into());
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
    println!(
        "debug gate: {}",
        if gate == 1 {
            "already open"
        } else {
            "opened for the watch"
        }
    );
    if gate == 0 {
        configuration::write_byte_verified(
            &mut session,
            ConfigurationView::Ram,
            DEBUG_GATE,
            1,
            page,
        )
        .await?;
    }
    let mut log = std::fs::File::create(&log_path)?;
    let outcome = watch(
        &mut session,
        &bulk,
        limits,
        seconds,
        stop.as_deref(),
        &mut log,
    )
    .await;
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
            "this watch is for {} internal version {} (X-E4 2.01)",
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

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

async fn watch(
    session: &mut Session,
    bulk: &FirmwareBulk,
    limits: DebugMemoryLimits,
    seconds: f64,
    stop: Option<&std::path::Path>,
    log: &mut std::fs::File,
) -> Result<(), Failure> {
    // Stock code: each bulk code check must hash as the catalog says.
    for check in &bulk.code_checks {
        let address = u32::try_from(check.address | bulk.code_alias)?;
        let size = u32::try_from(check.size)?;
        let bytes = read(session, address, size, limits).await?;
        if format!("{:x}", Sha256::digest(&bytes)) != check.sha256 {
            return Err(format!("{} at {address:#010x} is not stock; stopping", check.name).into());
        }
    }
    println!("stock code: {} checks match", bulk.code_checks.len());
    // Require the scanner table to hold the records X-E4 2.01 builds: rows 20
    // and 46 are ADC bands on channels 7 and 6, row 62 is a GPIO row.
    let rows = read(session, ROWS, (ROW_COUNT * ROW_BYTES) as u32, limits).await?;
    let record = |row: usize| &rows[row * ROW_BYTES..(row + 1) * ROW_BYTES];
    if record(20)[9] != 1
        || record(20)[12] != 7
        || u32_at(record(20), 16) != 14134
        || record(46)[12] != 6
        || u32_at(record(46), 16) != 0x36ca
        || record(62)[9] != 2
    {
        return Err("the scanner table does not hold the X-E4 2.01 records; stopping".into());
    }
    let table_hash = Sha256::digest(&rows);
    let pointer = u32_at(&read(session, CALIBRATION_POINTER, 4, limits).await?, 0);
    if !(0x0400_0000..0x0800_0000).contains(&pointer) {
        return Err(format!("calibration pointer {pointer:#010x} is not the expected RAM").into());
    }
    let calibration = read(
        session,
        pointer + CALIBRATION_FIRST,
        CALIBRATION_BYTES,
        limits,
    )
    .await?;
    let mut bands = Vec::new();
    for row in 0..ROW_COUNT {
        let r = &rows[row * ROW_BYTES..(row + 1) * ROW_BYTES];
        if r[9] != 1 {
            continue;
        }
        let (first, second) = (u32_at(r, 16), u32_at(r, 20));
        let word = |offset: u32| -> Option<u16> {
            let at = offset.checked_sub(CALIBRATION_FIRST)? as usize;
            (at + 2 <= calibration.len()).then(|| u16_at(&calibration, at))
        };
        bands.push(serde_json::json!({
            "row": row, "channel": r[12], "group": r[8],
            "offsets": [first, second], "words": [word(first), word(second)],
        }));
    }
    writeln!(
        log,
        "{}",
        serde_json::json!({
            "kind": "calibration", "pointer": format!("{pointer:#010x}"),
            "table_sha256": format!("{table_hash:x}"), "bands": bands,
        })
    )?;
    println!(
        "calibration: {} ADC rows logged; watching for {seconds} s",
        bands.len()
    );

    let start = Instant::now();
    let mut last_rows: Vec<usize> = Vec::new();
    let mut last_samples = [i32::MIN; SAMPLE_COUNT];
    let mut polls = 0u64;
    while start.elapsed().as_secs_f64() < seconds && !stop.is_some_and(|path| path.exists()) {
        let samples_bytes = read(session, SAMPLES, (SAMPLE_COUNT * 2) as u32, limits).await?;
        let rows = read(session, ROWS, (ROW_COUNT * ROW_BYTES) as u32, limits).await?;
        polls += 1;
        let samples: Vec<i32> = (0..SAMPLE_COUNT)
            .map(|c| i32::from(u16_at(&samples_bytes, c * 2)))
            .collect();
        let asserted: Vec<usize> = (0..ROW_COUNT)
            .filter(|row| rows[row * ROW_BYTES + 0x19] == 1)
            .collect();
        let moved = samples
            .iter()
            .zip(last_samples)
            .any(|(now, before)| before == i32::MIN || (now - before).abs() > SAMPLE_STEP);
        if asserted != last_rows || moved {
            let t = start.elapsed().as_secs_f64();
            let added: Vec<_> = asserted.iter().filter(|r| !last_rows.contains(r)).collect();
            let removed: Vec<_> = last_rows.iter().filter(|r| !asserted.contains(r)).collect();
            println!(
                "{t:7.2}s ch3 {:4} ch6 {:4} ch7 {:4}  rows {:?}  +{:?} -{:?}",
                samples[3], samples[6], samples[7], asserted, added, removed
            );
            writeln!(
                log,
                "{}",
                serde_json::json!({"kind":"change","t":t,"samples":samples,"rows":asserted})
            )?;
            last_rows = asserted;
            for (slot, value) in last_samples.iter_mut().zip(&samples) {
                *slot = *value;
            }
        }
    }
    let elapsed = start.elapsed().as_secs_f64();
    writeln!(
        log,
        "{}",
        serde_json::json!({"kind":"end","polls":polls,"seconds":elapsed})
    )?;
    println!("{polls} polls in {elapsed:.1} s");
    Ok(())
}
