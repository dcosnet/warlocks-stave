// ============================================================================
// WARLOCK'S STAVE: Firmware analysis (UEFI variables, ACPI tables)
// ============================================================================
//
// Lists firmware-level entries that fall outside the known set: UEFI NVRAM
// variables under vendor GUIDs nobody registered here, and ACPI tables
// whose signature the ACPI specification does not define or reserve.
// Firmware-injected executables (the WPBT table) are flagged on their own.

use std::path::Path;

use crate::polymorphic_ipc::{AdvancedTelemetryEvent, TelemetryEventCategory};

/// Vendor GUIDs of UEFI variables seen on ordinary systems.
pub const KNOWN_UEFI_VENDORS: &[(&str, &str)] = &[
    ("8be4df61-93ca-11d2-aa0d-00e098032b8c", "UEFI global variables"),
    ("d719b2cb-3d3a-4596-a3bc-dad00e67656f", "UEFI image security database (db/dbx)"),
    ("eb704011-1402-11d3-8e77-00a0c969723b", "UEFI monotonic counter"),
    ("4c19049f-4137-4dd3-9c10-8b97a83ffdfa", "UEFI memory type information"),
    ("605dab50-e046-4300-abb6-3dd810dd8b23", "shim"),
    ("4a67b082-0a4c-41cf-b6c7-440b29bb8c4f", "Boot Loader Interface (systemd-boot)"),
    ("77fa9abd-0359-4d32-bd60-28f4e78f784b", "Microsoft"),
    ("0abba7dc-e516-4167-bbf5-4d9d1c739416", "fwupd"),
];

/// ACPI table signatures defined or reserved by the ACPI specification
/// (6.5, tables 5.5 and 5.6), plus vendor tables common on PC firmware.
pub const KNOWN_ACPI_TABLES: &[&str] = &[
    // defined by ACPI
    "APIC", "BERT", "BGRT", "CCEL", "CPEP", "DSDT", "ECDT", "EINJ", "ERST", "FACP", "FACS",
    "FPDT", "GTDT", "HEST", "HMAT", "MISC", "MPST", "MSCT", "NFIT", "PCCT", "PDTT", "PHAT",
    "PMTT", "PPTT", "PSDT", "RAS2", "RASF", "RSDT", "SBST", "SDEV", "SLIT", "SRAT", "SSDT",
    "SVKL", "XSDT",
    // reserved by ACPI for other specifications
    "AEST", "AGDI", "APMT", "BDAT", "BOOT", "CDIT", "CEDT", "CRAT", "CSRT", "DBG2", "DBGP",
    "DMAR", "DRTM", "DTPR", "ETDT", "HPET", "IBFT", "IERS", "IORT", "IVRS", "KEYP", "LPIT",
    "MCFG", "MCHI", "MHSP", "MPAM", "MSDM", "NBFT", "PRMT", "RGRT", "SDEI", "SLIC", "SPCR",
    "SPMI", "STAO", "SWFT", "TCPA", "TPM2", "UEFI", "WAET", "WDAT", "WDDT", "WDRT", "WSMT",
    "XENV",
    // vendor tables found on common firmware
    "ASF!", "FIDT", "NHLT", "VFCT", "MATR", "OEMB",
];

/// WPBT, the Platform Binary Table: firmware hands the OS an executable to
/// run at boot. Legitimate uses exist (anti-theft agents); so does abuse.
pub const WPBT: &str = "WPBT";

/// The vendor GUID at the end of an efivarfs file name (Name-GUID).
pub fn variable_guid(file_name: &str) -> Option<&str> {
    let guid = file_name.get(file_name.len().checked_sub(36)?..)?;
    let well_formed = guid.char_indices().all(|(i, c)| match i {
        8 | 13 | 18 | 23 => c == '-',
        _ => c.is_ascii_hexdigit(),
    });
    (well_formed && file_name.len() > 37 && file_name.as_bytes()[file_name.len() - 37] == b'-')
        .then_some(guid)
}

/// Name of a known vendor GUID.
pub fn known_vendor(guid: &str) -> Option<&'static str> {
    KNOWN_UEFI_VENDORS
        .iter()
        .find(|(g, _)| g.eq_ignore_ascii_case(guid))
        .map(|(_, name)| *name)
}

/// Table signature of a sysfs ACPI entry: SSDT1 -> SSDT.
pub fn table_signature(entry: &str) -> &str {
    entry.trim_end_matches(|c: char| c.is_ascii_digit())
}

pub struct HardwareFirmwareAnalyzer;

impl HardwareFirmwareAnalyzer {
    /// UEFI NVRAM variables (efivarfs) under unlisted vendor GUIDs.
    pub fn audit_uefi_nvram() -> Vec<AdvancedTelemetryEvent> {
        Self::audit_uefi_nvram_in(Path::new("/sys/firmware/efi/efivars"))
    }

    pub fn audit_uefi_nvram_in(dir: &Path) -> Vec<AdvancedTelemetryEvent> {
        let mut events = Vec::new();
        let Ok(entries) = std::fs::read_dir(dir) else {
            return events; // legacy BIOS boot, or efivarfs not mounted
        };
        let mut names: Vec<String> =
            entries.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        for name in names {
            let message = match variable_guid(&name) {
                Some(guid) if known_vendor(guid).is_some() => continue,
                Some(guid) => format!("UEFI variable under an unlisted vendor GUID {guid}: {name}"),
                None => format!("efivarfs entry without a vendor GUID: {name}"),
            };
            events.push(AdvancedTelemetryEvent {
                category: TelemetryEventCategory::FirmwareAnomaly,
                message,
                pid: 0,
                severity: 1,
            });
        }
        events
    }

    /// ACPI tables (sysfs) outside the specification's signature list,
    /// and any WPBT table.
    pub fn detect_stealth_sideload_signals() -> Vec<AdvancedTelemetryEvent> {
        Self::detect_stealth_sideload_signals_in(Path::new("/sys/firmware/acpi/tables"))
    }

    pub fn detect_stealth_sideload_signals_in(dir: &Path) -> Vec<AdvancedTelemetryEvent> {
        let mut events = Vec::new();
        let Ok(entries) = std::fs::read_dir(dir) else {
            return events;
        };
        let mut names: Vec<String> = entries
            .flatten()
            .filter(|e| e.file_type().map(|t| !t.is_dir()).unwrap_or(false))
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        for name in names {
            let sig = table_signature(&name);
            let (message, severity) = if sig == WPBT {
                (
                    format!("ACPI table {name}: firmware supplies an executable for the OS to run at boot"),
                    3,
                )
            } else if KNOWN_ACPI_TABLES.contains(&sig) || sig.starts_with("OEM") {
                continue;
            } else {
                (format!("ACPI table {name} is not a signature the ACPI specification lists"), 1)
            };
            events.push(AdvancedTelemetryEvent {
                category: TelemetryEventCategory::FirmwareAnomaly,
                message,
                pid: 0,
                severity,
            });
        }
        events
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir_with(files: &[&str], dirs: &[&str]) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "stave-fw-{}-{}",
            std::process::id(),
            files.first().copied().unwrap_or("x").replace('!', "_")
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        for f in files {
            std::fs::write(d.join(f), b"").unwrap();
        }
        for s in dirs {
            std::fs::create_dir_all(d.join(s)).unwrap();
        }
        d
    }

    #[test]
    fn guid_parsing() {
        assert_eq!(
            variable_guid("BootOrder-8be4df61-93ca-11d2-aa0d-00e098032b8c"),
            Some("8be4df61-93ca-11d2-aa0d-00e098032b8c")
        );
        assert_eq!(variable_guid("short"), None);
        assert_eq!(variable_guid("X-8be4df61x93ca-11d2-aa0d-00e098032b8c"), None);
        assert_eq!(known_vendor("D719B2CB-3D3A-4596-A3BC-DAD00E67656F"), Some("UEFI image security database (db/dbx)"));
    }

    #[test]
    fn nvram_flags_only_unlisted_vendors() {
        let d = dir_with(
            &[
                "BootOrder-8be4df61-93ca-11d2-aa0d-00e098032b8c",
                "MokListRT-605dab50-e046-4300-abb6-3dd810dd8b23",
                "Implant-12345678-1234-1234-1234-123456789abc",
            ],
            &[],
        );
        let ev = HardwareFirmwareAnalyzer::audit_uefi_nvram_in(&d);
        assert_eq!(ev.len(), 1);
        assert!(ev[0].message.contains("Implant"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn acpi_uses_the_spec_list() {
        // what this test host's firmware exports, plus a WPBT and an unknown
        let d = dir_with(
            &["APIC", "ASF!", "DMAR", "DSDT", "FACP", "FIDT", "MSCT", "SSDT1", "SSDT2", "WDDT", "UEFI", "NITR", "WPBT"],
            &["data", "dynamic"],
        );
        let ev = HardwareFirmwareAnalyzer::detect_stealth_sideload_signals_in(&d);
        let flagged: Vec<_> = ev.iter().map(|e| (e.message.split_whitespace().nth(2).unwrap().to_string(), e.severity)).collect();
        assert_eq!(flagged, vec![("NITR".to_string(), 1), ("WPBT:".to_string(), 3)]);
        let _ = std::fs::remove_dir_all(&d);
    }
}
