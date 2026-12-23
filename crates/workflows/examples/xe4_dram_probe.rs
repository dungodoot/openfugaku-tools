//! Probe the DRAM an X-E4 2.01 in service mode maps for its processors, reading only.
//!
//! The report is the mapping at the moment of the probe, not the installed
//! capacity: the firmware's DRAM power control maps its four 512 MiB areas below
//! 0x80000000 for the processors by power mode (the area table at 0x0156cc90).
//!
//! xe4_dram_probe [--device BUS-PORTS]
//! xe4_dram_probe --table FILE
//!
//! `--table` checks and summarizes a saved 16 KiB table, such as an emulator
//! `--dump 0x11c000:0x4000`, without a camera.
//!
//! The camera must be connected in service mode with nothing else using its
//! USB connection. The probe:
//!
//! 1. requires the X-E4 product name and internal version, and the stock code
//!    the catalog's bulk checks hash;
//! 2. opens the RAM debug gate (configuration RAM byte 0xf7) when it is
//!    closed, as the X-E4 stock flash backup does, and closes it afterwards;
//! 3. reads the live level-1 translation table at 0x11c000, requires it to map
//!    the stock code one to one as normal memory, or stops, and reports what it
//!    maps for the processors in each 256 MiB of address space;
//! 4. reads each stock code check again 512 MiB, 1 GiB and 1.5 GiB higher,
//!    where the table maps normal memory, and reports whether the bytes repeat
//!    (the DRAM mirrors) or differ (distinct DRAM);
//! 5. samples the normal memory the table maps in each 256 MiB and reports
//!    whether it holds data.
//!
//! The only write is the RAM debug gate. Nothing is stored, no code is
//! uploaded and no address the table leaves unmapped or maps as a device is
//! read. The report holds addresses, classifications and SHA-256 prefixes,
//! never memory contents.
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
/// RAM configuration byte that opens debug memory access.
const DEBUG_GATE: u32 = 0xf7;
/// The X-E4 2.01 first-stage loader builds its level-1 table here (the
/// default of the table pointer at 0x5b2ac) and loads it into TTBR0 at
/// 0x58b48; no later image writes TTBR0. The application rewrites the
/// entries in place.
const TABLE: u32 = 0x0011_c000;
const TABLE_BYTES: u32 = 0x4000;
const MIB: u32 = 1 << 20;
const AREA: u32 = 512 * MIB;
/// Address space summarized and sampled together.
const BLOCK: u32 = 256 * MIB;
/// Offsets at which a mirror of the low code would repeat.
const MIRROR_OFFSETS: [u32; 3] = [AREA, 2 * AREA, 3 * AREA];
/// Samples per 256 MiB block, and bytes per sample.
const SAMPLES: u32 = 16;
const SAMPLE_BYTES: u32 = 256;

fn main() {
    if let Err(error) = futures_lite::future::block_on(run()) {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}

type Failure = Box<dyn std::error::Error>;

async fn run() -> Result<(), Failure> {
    let mut args = std::env::args().skip(1);
    let mut device_key = None;
    let mut saved_table = None;
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--device" => device_key = Some(args.next().ok_or("--device needs BUS-PORTS")?),
            "--table" => saved_table = Some(args.next().ok_or("--table needs FILE")?),
            _ => {
                return Err("usage: xe4_dram_probe [--device BUS-PORTS] | --table FILE".into());
            }
        }
    }
    let selected = ReferenceCatalog::bundled()?.resolve_firmware(FIRMWARE_ID)?;
    let bulk = selected
        .bulk
        .ok_or("the catalog has no X-E4 2.01 bulk facts")?;
    if let Some(path) = saved_table {
        let table = std::fs::read(path)?;
        if table.len() != TABLE_BYTES as usize {
            return Err(format!("a table is {TABLE_BYTES} bytes").into());
        }
        let entries = decode_table(&table);
        println!("translation table: sha256 {}", short(&table));
        for check in &bulk.code_checks {
            let address = u32::try_from(check.address | bulk.code_alias)?;
            let size = u32::try_from(check.size)?;
            let mapped = readable(&entries, address, size);
            println!(
                "stock code {} at {address:#010x}: {}",
                check.name,
                match mapped {
                    Some(physical) if physical == address => "mapped one to one".to_string(),
                    Some(physical) => format!("mapped to physical {physical:#010x}"),
                    None => "not mapped as normal memory".to_string(),
                }
            );
        }
        for line in summarize(&entries) {
            println!("  {line}");
        }
        let samples: usize = (0..4096 / (BLOCK / MIB))
            .map(|block| sample_addresses(&entries, block).len())
            .sum();
        println!("a camera run would read {samples} samples");
        return Ok(());
    }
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
    connection.set_tool("X-E4 DRAM probe".into());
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
            "opened for the probe"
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
    let outcome = probe(&mut session, &bulk, limits).await;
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
    println!("done: pull the battery to leave service mode (do not use the OFF switch)");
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
            "this probe is for {} internal version {} (X-E4 2.01)",
            bulk.product, bulk.internal_version
        )
        .into());
    }
    Ok(())
}

/// Close the gate the probe opened, unless its owner changed meanwhile.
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

async fn probe(
    session: &mut Session,
    bulk: &FirmwareBulk,
    limits: DebugMemoryLimits,
) -> Result<(), Failure> {
    // Stock code: each bulk code check must hash as the catalog says.
    let mut references = Vec::new();
    for check in &bulk.code_checks {
        let address = u32::try_from(check.address | bulk.code_alias)?;
        let size = u32::try_from(check.size)?;
        let bytes = read(session, address, size, limits).await?;
        let hash = hex(&Sha256::digest(&bytes));
        if hash != check.sha256 {
            return Err(format!("{} at {address:#010x} is not stock; stopping", check.name).into());
        }
        println!(
            "stock code: {} at {address:#010x} ({size} bytes) matches",
            check.name
        );
        references.push((address, size, hash));
    }

    // The live level-1 table.
    let table = read(session, TABLE, TABLE_BYTES, limits).await?;
    let entries = decode_table(&table);
    println!(
        "translation table at {TABLE:#010x}: sha256 {}",
        short(&table)
    );
    if references
        .iter()
        .any(|(address, size, _)| readable(&entries, *address, *size) != Some(*address))
    {
        return Err(
            "the table does not map the stock code one to one; it is not the live table, \
             not reading further"
                .into(),
        );
    }
    for line in summarize(&entries) {
        println!("  {line}");
    }

    // Mirror test with the stock code.
    for (address, size, hash) in &references {
        for offset in MIRROR_OFFSETS {
            let Some(target) = address.checked_add(offset) else {
                continue;
            };
            let label = format!("{address:#010x} + {:>4} MiB = {target:#010x}", offset / MIB);
            match readable(&entries, target, *size) {
                Some(physical) => {
                    let bytes = read(session, target, *size, limits).await?;
                    let result = if hex(&Sha256::digest(&bytes)) == *hash {
                        "MIRROR (same bytes as the stock code)"
                    } else {
                        "distinct"
                    };
                    println!(
                        "mirror test: {label} (physical {physical:#010x}): {result}, sha256 {}",
                        short(&bytes)
                    );
                }
                None => println!("mirror test: {label}: not mapped as normal memory; not read"),
            }
        }
    }

    // Samples of the normal memory mapped in each 256 MiB block.
    for block in 0..(4096 / (BLOCK / MIB)) {
        let addresses = sample_addresses(&entries, block);
        if addresses.is_empty() {
            continue;
        }
        let mut counts = [0u32; 3]; // zero, ff, data
        let mut physical = Vec::new();
        for address in addresses {
            let bytes = read(session, address, SAMPLE_BYTES, limits).await?;
            counts[classify(&bytes) as usize] += 1;
            physical.extend(readable(&entries, address, SAMPLE_BYTES));
        }
        println!(
            "samples {:#010x}-{:#011x}: {} with data, {} zero, {} 0xff (physical {:#010x}..{:#010x})",
            block * BLOCK,
            u64::from(block * BLOCK) + u64::from(BLOCK),
            counts[2],
            counts[0],
            counts[1],
            physical.iter().min().copied().unwrap_or(0),
            physical.iter().max().copied().unwrap_or(0),
        );
    }
    Ok(())
}

/// One level-1 descriptor of the ARMv7 short-descriptor format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Entry {
    Fault,
    /// A level-2 page table; the probe does not follow it.
    Pages,
    Section {
        physical: u32,
        memory: Memory,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Memory {
    Normal,
    Device,
}

fn decode_table(table: &[u8]) -> Vec<Entry> {
    let (words, _) = table.as_chunks::<4>();
    words
        .iter()
        .map(|word| decode(u32::from_le_bytes(*word)))
        .collect()
}

fn decode(word: u32) -> Entry {
    match word & 3 {
        0 => Entry::Fault,
        1 => Entry::Pages,
        _ => {
            let tex = (word >> 12) & 7;
            let cb = (word >> 2) & 3;
            // Without TEX remap: TEX 0 with C=0 is strongly ordered (B=0) or
            // device (B=1); TEX 2 with C=B=0 is device. Everything else is normal.
            let memory = match (tex, cb) {
                (0, 0) | (0, 1) | (2, 0) => Memory::Device,
                _ => Memory::Normal,
            };
            let physical = if word & (1 << 18) != 0 {
                word & 0xff00_0000 // supersection
            } else {
                word & 0xfff0_0000
            };
            Entry::Section { physical, memory }
        }
    }
}

/// The physical address of `address`, when every MiB of the range is a
/// section of normal memory.
fn readable(entries: &[Entry], address: u32, size: u32) -> Option<u32> {
    let last = address.checked_add(size.checked_sub(1)?)?;
    let mut physical = None;
    for mib in (address >> 20)..=(last >> 20) {
        match entries.get(mib as usize)? {
            Entry::Section {
                physical: base,
                memory: Memory::Normal,
            } => {
                if mib == address >> 20 {
                    physical = Some(base | (address & (MIB - 1)));
                }
            }
            _ => return None,
        }
    }
    physical
}

/// What the table maps in each 256 MiB of address space: normal and device
/// sections, level-2 page tables and unmapped MiB, and the physical extent of
/// the normal sections; then the overall physical extent.
fn summarize(entries: &[Entry]) -> Vec<String> {
    let per = (BLOCK / MIB) as usize;
    let mut lines = Vec::new();
    let mut highest = None;
    let mut distinct = std::collections::BTreeSet::new();
    for (block, chunk) in entries.chunks(per).enumerate() {
        let (mut normal, mut device, mut pages, mut fault) = (0, 0, 0, 0);
        let mut physical: Option<(u32, u32)> = None;
        for entry in chunk {
            match *entry {
                Entry::Fault => fault += 1,
                Entry::Pages => pages += 1,
                Entry::Section {
                    memory: Memory::Device,
                    ..
                } => device += 1,
                Entry::Section {
                    physical: base,
                    memory: Memory::Normal,
                } => {
                    normal += 1;
                    distinct.insert(base);
                    let end = u64::from(base) + u64::from(MIB);
                    highest = highest.max(Some(end));
                    physical = Some(match physical {
                        Some((low, high)) => (low.min(base), high.max(base)),
                        None => (base, base),
                    });
                }
            }
        }
        let extent = physical.map_or("-".to_string(), |(low, high)| {
            format!(
                "physical {low:#010x}-{:#011x}",
                u64::from(high) + u64::from(MIB)
            )
        });
        lines.push(format!(
            "{:#010x}: {normal:3} normal, {device:3} device, {pages:3} page tables, {fault:3} unmapped MiB; {extent}",
            (block as u64) * u64::from(BLOCK)
        ));
    }
    lines.push(match highest {
        Some(end) => format!(
            "normal memory sections reach physical {end:#011x}; {} distinct physical MiB",
            distinct.len()
        ),
        None => "no normal memory sections".to_string(),
    });
    lines
}

/// Up to SAMPLES addresses spread over the normal-memory MiB of one block.
fn sample_addresses(entries: &[Entry], block: u32) -> Vec<u32> {
    let per = BLOCK / MIB;
    let mapped: Vec<u32> = (block * per..(block + 1) * per)
        .filter(|&mib| readable(entries, (mib << 20) + MIB / 2, SAMPLE_BYTES).is_some())
        .collect();
    let step = mapped.len().div_ceil(SAMPLES as usize).max(1);
    mapped
        .iter()
        .step_by(step)
        .map(|&mib| (mib << 20) + MIB / 2)
        .collect()
}

/// 0 all zero, 1 all 0xff, 2 anything else.
fn classify(bytes: &[u8]) -> u8 {
    if bytes.iter().all(|&b| b == 0) {
        0
    } else if bytes.iter().all(|&b| b == 0xff) {
        1
    } else {
        2
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn short(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))[..16].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(physical: u32, tex: u32, c: u32, b: u32) -> u32 {
        physical | (tex << 12) | (c << 3) | (b << 2) | 2
    }

    fn table(words: impl Fn(u32) -> u32) -> Vec<u8> {
        (0..4096u32)
            .flat_map(|mib| words(mib).to_le_bytes())
            .collect()
    }

    #[test]
    fn descriptors_decode_by_type_and_memory_attributes() {
        assert_eq!(decode(0), Entry::Fault);
        assert_eq!(decode(0x1234_5401), Entry::Pages);
        assert_eq!(
            decode(section(0x4010_0000, 1, 1, 1)),
            Entry::Section {
                physical: 0x4010_0000,
                memory: Memory::Normal
            }
        );
        assert_eq!(
            decode(section(0xf000_0000, 0, 0, 1)),
            Entry::Section {
                physical: 0xf000_0000,
                memory: Memory::Device
            }
        );
        assert_eq!(
            decode(section(0xf100_0000, 0, 0, 0)),
            Entry::Section {
                physical: 0xf100_0000,
                memory: Memory::Device
            }
        );
    }

    #[test]
    fn only_normal_memory_sections_are_readable() {
        let entries = decode_table(&table(|mib| match mib {
            0 => 0x0011_8001,                       // a level-2 table
            0x071 => section(0x0700_0000, 6, 0, 1), // an alias
            1..=511 => section(mib << 20, 6, 0, 1),
            0xf00..=0xfff => section(mib << 20, 0, 0, 1),
            _ => 0,
        }));
        assert_eq!(readable(&entries, 0x0000_0040, 4), None); // pages are not followed
        assert_eq!(readable(&entries, 0x2010_0040, 256), None);
        assert_eq!(readable(&entries, 0x1010_0040, 256), Some(0x1010_0040));
        assert_eq!(readable(&entries, 0x0710_0040, 4), Some(0x0700_0040));
        assert_eq!(readable(&entries, 0x1fff_ff80, 256), None); // crosses into unmapped
        assert_eq!(readable(&entries, 0xf010_0000, 4), None); // device
        let lines = summarize(&entries);
        assert_eq!(
            lines[0],
            "0x00000000: 255 normal,   0 device,   1 page tables,   0 unmapped MiB; physical 0x00100000-0x010000000"
        );
        assert_eq!(
            lines[1],
            "0x10000000: 256 normal,   0 device,   0 page tables,   0 unmapped MiB; physical 0x10000000-0x020000000"
        );
        assert_eq!(
            lines[15],
            "0xf0000000:   0 normal, 256 device,   0 page tables,   0 unmapped MiB; -"
        );
        assert_eq!(
            lines[16],
            "normal memory sections reach physical 0x020000000; 510 distinct physical MiB"
        );
        assert_eq!(sample_addresses(&entries, 0).len(), 16);
        assert!(sample_addresses(&entries, 2).is_empty());
        assert!(
            sample_addresses(&entries, 0)
                .iter()
                .all(|&a| readable(&entries, a, SAMPLE_BYTES).is_some())
        );
    }

    #[test]
    fn samples_classify_zero_erased_and_data() {
        assert_eq!(classify(&[0; 8]), 0);
        assert_eq!(classify(&[0xff; 8]), 1);
        assert_eq!(classify(&[0, 1]), 2);
    }
}
