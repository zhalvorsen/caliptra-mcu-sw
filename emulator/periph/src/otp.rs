/*++

Licensed under the Apache-2.0 license.

File Name:

    otp.rs

Abstract:

    OpenTitan OTP Open Source Controller emulated device.
    The fuses and the direct access interface (DAI) are in the fuse controller
    that the MCU shares with Caliptra. This adds the registers that Caliptra
    does not use, provisioning, and storage between runs.

--*/
use caliptra_emu_bus::{Bus, ReadWriteRegister};
use caliptra_emu_periph::dma::otp_fc::{DaiCmd, FuseController, OtpPartition};
use caliptra_emu_types::{RvAddr, RvData, RvSize};
use caliptra_image_types::FwVerificationPqcKeyType;
use caliptra_mcu_emulator_registers_generated::otp::OtpGenerated;
use caliptra_mcu_registers_generated::fuses::{self};
use caliptra_mcu_registers_generated::otp_ctrl::{bits::OtpStatus, regs::OtpCtrl};
use serde::{Deserialize, Serialize};
use std::cell::{Cell, RefCell};
use std::fs::File;
use std::io::{Read, Seek};
use std::mem::offset_of;
use std::path::{Path, PathBuf};
use std::rc::Rc;
#[allow(unused_imports)] // Rust compiler doesn't like these
use tock_registers::interfaces::{Readable, Writeable};

/// Registers that are in the shared fuse controller.
const OTP_STATUS: RvAddr = offset_of!(OtpCtrl, otp_status) as RvAddr;
const DIRECT_ACCESS_REGWEN: RvAddr = offset_of!(OtpCtrl, direct_access_regwen) as RvAddr;
const DIRECT_ACCESS_CMD: RvAddr = offset_of!(OtpCtrl, direct_access_cmd) as RvAddr;
const DIRECT_ACCESS_ADDRESS: RvAddr = offset_of!(OtpCtrl, direct_access_address) as RvAddr;
const DIRECT_ACCESS_WDATA_0: RvAddr =
    offset_of!(OtpCtrl, dai_wdata_rf_direct_access_wdata_0) as RvAddr;
const DIRECT_ACCESS_WDATA_1: RvAddr =
    offset_of!(OtpCtrl, dai_wdata_rf_direct_access_wdata_1) as RvAddr;
const DIRECT_ACCESS_RDATA_0: RvAddr =
    offset_of!(OtpCtrl, dai_rdata_rf_direct_access_rdata_0) as RvAddr;
const DIRECT_ACCESS_RDATA_1: RvAddr =
    offset_of!(OtpCtrl, dai_rdata_rf_direct_access_rdata_1) as RvAddr;
#[cfg(hw_rev = "latest")]
const SECRET_DIGEST_READ_LOCK: RvAddr = offset_of!(OtpCtrl, secret_digest_read_lock) as RvAddr;

const TOTAL_SIZE: usize = fuses::LIFE_CYCLE_BYTE_OFFSET + fuses::LIFE_CYCLE_BYTE_SIZE;

/// Used to hold the state that is saved between emulator runs.
#[derive(Deserialize, Serialize)]
struct OtpState {
    partitions: Vec<u8>,
    digests: Vec<u32>,
}

#[derive(Default, Clone)]
pub struct OtpArgs {
    pub fips_zeroization_cmd: Rc<Cell<bool>>,
    pub file_name: Option<PathBuf>,
    pub raw_memory: Option<Vec<u8>>,
    pub owner_pk_hash: Option<[u8; 48]>,
    pub vendor_pk_hash: Option<[u8; 48]>,
    pub vendor_pqc_type: Option<FwVerificationPqcKeyType>,
    pub soc_manifest_svn: Option<u8>,
    pub mcu_runtime_svn: Option<u8>,
    pub soc_manifest_max_svn: Option<u8>,
    pub vendor_hashes_prod_partition: Option<Vec<u8>>,
    pub vendor_test_partition: Option<Vec<u8>>,
    pub idevid_manufacturer_serial_number: Option<[u8; 16]>,
    /// Raw lifecycle partition data (LIFECYCLE_MEM_SIZE bytes) to provision.
    /// If set, written to the LIFE_CYCLE partition in OTP.
    pub lifecycle_state: Option<Vec<u8>>,
}

//#[derive(Bus)]
#[allow(dead_code)]
pub struct Otp {
    /// File to store the OTP partitions.
    file: Option<File>,
    /// Fuses and DAI, shared with Caliptra.
    fuse_controller: FuseController,
    partitions: Rc<RefCell<Vec<u8>>>,
    /// Digests as of the last reset.
    digests: [u32; fuses::OTP_PARTITIONS.len() * 2],
    generated: OtpGenerated,
    fips_zeroization_cmd: Rc<Cell<bool>>,
    /// Log of DAI read / write / digest commands, if enabled with
    /// `enable_dai_log`.
    dai_log: Option<Rc<RefCell<Vec<String>>>>,
    /// Running DAI command to add to `dai_log` when it completes.
    pending_log: Option<DaiCmd>,
}

// Ensure that we save the state before we drop the OTP instance.
impl Drop for Otp {
    fn drop(&mut self) {
        self.save_to_file().unwrap();
        if let Some(file) = &mut self.file {
            file.sync_all().unwrap();
        }
    }
}

#[allow(dead_code)]
impl Otp {
    /// `fuse_controller` must have the partitions from [`Otp::fuse_partitions`].
    pub fn new(fuse_controller: FuseController, args: OtpArgs) -> Result<Self, std::io::Error> {
        let file = if let Some(path) = args.file_name {
            Some(
                std::fs::File::options()
                    .read(true)
                    .write(true)
                    .create(true)
                    .truncate(false)
                    .open(path)?,
            )
        } else {
            None
        };

        let partitions = fuse_controller.fuses();
        assert_eq!(
            partitions.borrow().len(),
            TOTAL_SIZE,
            "The fuse controller has the wrong fuse map"
        );

        if let Some(raw_memory) = args.raw_memory {
            if raw_memory.len() > TOTAL_SIZE {
                Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "Raw memory is too large",
                ))?;
            }
            partitions.borrow_mut()[..raw_memory.len()].copy_from_slice(&raw_memory);
        }

        let mut otp = Self {
            file,
            fuse_controller,
            partitions,
            digests: [0; fuses::OTP_PARTITIONS.len() * 2],
            generated: OtpGenerated::default(),
            fips_zeroization_cmd: args.fips_zeroization_cmd.clone(),
            dai_log: None,
            pending_log: None,
        };
        otp.read_from_file()?;
        if let Some(mut vendor_pk_hash) = args.vendor_pk_hash {
            swap_endianness(&mut vendor_pk_hash);
            otp.partitions.borrow_mut()[fuses::VENDOR_HASHES_MANUF_PARTITION_BYTE_OFFSET
                ..fuses::VENDOR_HASHES_MANUF_PARTITION_BYTE_OFFSET + 48]
                .copy_from_slice(&vendor_pk_hash);
        }
        if let Some(mut owner_pk_hash) = args.owner_pk_hash {
            swap_endianness(&mut owner_pk_hash);
            let offset = fuses::OTP_CPTRA_SS_OWNER_PK_HASH.byte_offset;
            let size = fuses::OTP_CPTRA_SS_OWNER_PK_HASH.byte_size;
            otp.partitions.borrow_mut()[offset..offset + size].copy_from_slice(&owner_pk_hash);
        }
        // Encode as bit-count + duplication to match the fuse layout
        // (OneHotLinear{MajorityVote,Or}, bits: 2, duplication: 3):
        // MLDSA = thermometer value 1 (bit 0 set), duplicated 3x = 0b000111 = 0x07.
        // LMS   = thermometer value 2 (bits 0-1 set), duplicated 3x = 0b111111 = 0x3F.
        if let Some(pqc_type) = args.vendor_pqc_type {
            let val: u8 = match pqc_type {
                FwVerificationPqcKeyType::MLDSA => 0x07,
                FwVerificationPqcKeyType::LMS => 0x3F,
            };
            otp.partitions.borrow_mut()[fuses::VENDOR_HASHES_MANUF_PARTITION_BYTE_OFFSET + 48] =
                val;
        }
        {
            let mut partitions = otp.partitions.borrow_mut();
            if let Some(serial_number) = args.idevid_manufacturer_serial_number {
                const MANUFACTURER_SERIAL_NUMBER_OFFSET: usize = 12 * size_of::<u32>();
                let start = fuses::OTP_CPTRA_CORE_IDEVID_CERT_IDEVID_ATTR.byte_offset
                    + MANUFACTURER_SERIAL_NUMBER_OFFSET;
                let end = start + serial_number.len();
                if partitions[start..end].iter().all(|&byte| byte == 0) {
                    partitions[start..end].copy_from_slice(&serial_number);
                }
            }

            if let Some(max_svn) = args.soc_manifest_max_svn {
                let start = fuses::OTP_CPTRA_CORE_SOC_MANIFEST_MAX_SVN.byte_offset;
                partitions[start..start + 4].copy_from_slice(&u32::from(max_svn).to_le_bytes());
            }
            if let Some(soc_manifest_svn) = args.soc_manifest_svn {
                let svn_bitmap = Self::svn_to_bitmap(soc_manifest_svn as u32);
                let start = fuses::OTP_CPTRA_CORE_SOC_MANIFEST_SVN.byte_offset;
                partitions[start..start + svn_bitmap.len()].copy_from_slice(&svn_bitmap);
            }
            if let Some(mcu_runtime_svn) = args.mcu_runtime_svn {
                #[cfg(hw_capability = "mcu-rt-svn-fuse")]
                {
                    if mcu_runtime_svn > 128 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            format!("MCU runtime SVN {} exceeds maximum 128", mcu_runtime_svn),
                        ));
                    }
                    let svn_bitmap = Self::svn_to_bitmap(mcu_runtime_svn as u32);
                    let start = fuses::OTP_MCU_RUNTIME_SVN.byte_offset;
                    partitions[start..start + svn_bitmap.len()].copy_from_slice(&svn_bitmap);
                }
                #[cfg(not(hw_capability = "mcu-rt-svn-fuse"))]
                {
                    let _ = mcu_runtime_svn;
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "MCU runtime SVN fuse is not supported on this hardware revision",
                    ));
                }
            }

            if let Some(vendor_hashes_prod_partition) = args.vendor_hashes_prod_partition {
                let dst_start = fuses::VENDOR_HASHES_PROD_PARTITION_BYTE_OFFSET;
                let max_len = fuses::VENDOR_HASHES_PROD_PARTITION_BYTE_SIZE;
                let copy_len = vendor_hashes_prod_partition.len().min(max_len);
                partitions[dst_start..dst_start + copy_len]
                    .copy_from_slice(&vendor_hashes_prod_partition[..copy_len]);
            }
            if let Some(vendor_test_partition) = args.vendor_test_partition {
                let dst_start = fuses::VENDOR_TEST_PARTITION_BYTE_OFFSET;
                let max_len = fuses::VENDOR_TEST_PARTITION_BYTE_SIZE;
                let copy_len = vendor_test_partition.len().min(max_len);
                partitions[dst_start..dst_start + copy_len]
                    .copy_from_slice(&vendor_test_partition[..copy_len]);
            }

            // Provision lifecycle fuses if provided and current fuses are blank.
            if let Some(lc_data) = args.lifecycle_state {
                let lc_start = fuses::LIFE_CYCLE_BYTE_OFFSET;
                let lc_end = lc_start + fuses::LIFE_CYCLE_BYTE_SIZE;
                let current_lc = &partitions[lc_start..lc_end];
                if current_lc.iter().all(|&b| b == 0) {
                    let copy_len = lc_data.len().min(fuses::LIFE_CYCLE_BYTE_SIZE);
                    partitions[lc_start..lc_start + copy_len].copy_from_slice(&lc_data[..copy_len]);
                }
            }
        }

        otp.latch_digests()?;
        Ok(otp)
    }

    /// Memory map size.
    pub fn mmap_size(&self) -> RvAddr {
        4096
    }

    /// Returns a clone of the shared partitions reference.
    /// This allows the model to hold a reference to the OTP memory.
    pub fn partitions_ref(&self) -> Rc<RefCell<Vec<u8>>> {
        self.partitions.clone()
    }

    /// Extract the raw lifecycle partition bytes from OTP partition data.
    /// Returns None if the lifecycle region is all zeros (unprovisioned).
    pub fn lifecycle_bytes_from_partitions(partitions: &[u8]) -> Option<Vec<u8>> {
        let lc_start = fuses::LIFE_CYCLE_BYTE_OFFSET;
        let lc_end = lc_start + fuses::LIFE_CYCLE_BYTE_SIZE;
        if partitions.len() < lc_end {
            return None;
        }
        let lc_data = &partitions[lc_start..lc_end];
        if lc_data.iter().all(|&b| b == 0) {
            None
        } else {
            Some(lc_data.to_vec())
        }
    }

    /// Read the lifecycle partition bytes from a saved OTP file.
    /// Returns None if file doesn't exist, is empty, or lifecycle is unprovisioned.
    pub fn read_lifecycle_from_file(path: &Path) -> Option<Vec<u8>> {
        let mut file = File::open(path).ok()?;
        let len = file.metadata().ok()?.len();
        if len == 0 {
            return None;
        }
        let mut contents = Vec::new();
        file.read_to_end(&mut contents).ok()?;
        let state: OtpState = serde_json::from_slice(&contents).ok()?;
        Self::lifecycle_bytes_from_partitions(&state.partitions)
    }

    /// Start logging DAI read / write / digest commands, one line per
    /// command, and return the shared log. Callers drain it as they go.
    pub fn enable_dai_log(&mut self) -> Rc<RefCell<Vec<String>>> {
        self.dai_log
            .get_or_insert_with(|| Rc::new(RefCell::new(Vec::new())))
            .clone()
    }

    /// Log the DAI command that was running, if it has completed.
    fn flush_dai_log(&mut self) {
        if self.dai_status() & OtpStatus::DaiIdle::SET.value == 0 {
            return;
        }
        let (Some(cmd), Some(log)) = (self.pending_log.take(), self.dai_log.clone()) else {
            return;
        };
        let addr = self.fc_read(DIRECT_ACCESS_ADDRESS);
        let (name, data) = match cmd {
            DaiCmd::Read => ("RD ", [DIRECT_ACCESS_RDATA_0, DIRECT_ACCESS_RDATA_1]),
            DaiCmd::Write => ("WR ", [DIRECT_ACCESS_WDATA_0, DIRECT_ACCESS_WDATA_1]),
            DaiCmd::Digest => ("DIG", [DIRECT_ACCESS_RDATA_0, DIRECT_ACCESS_RDATA_1]),
            DaiCmd::Zeroize => ("ZER", [DIRECT_ACCESS_RDATA_0, DIRECT_ACCESS_RDATA_1]),
        };
        let [lo, hi] = data.map(|offset| self.fc_read(offset));
        let error = match self.fuse_controller.dai_error() {
            Some(error) => format!(" ({error:?})"),
            None => String::new(),
        };
        log.borrow_mut().push(format!(
            "DAI {name} @ 0x{addr:04x}: data=0x{hi:08x}_{lo:08x}{error}"
        ));
    }

    /// Fuse map for the fuse controller that this device shares with Caliptra.
    pub fn fuse_partitions() -> Vec<OtpPartition> {
        fuses::OTP_PARTITIONS
            .iter()
            .enumerate()
            .map(|(i, p)| OtpPartition {
                byte_offset: p.byte_offset,
                byte_size: p.byte_size,
                secret: p.secret,
                zeroizable: p.zeroizable,
                hw_digest: p.hw_digest,
                digest_offset: p.digest_offset,
                scramble_key: scramble_key(i),
            })
            .collect()
    }

    fn fc_read(&mut self, offset: RvAddr) -> RvData {
        self.fuse_controller.read(RvSize::Word, offset).unwrap()
    }

    fn fc_write(&mut self, offset: RvAddr, val: RvData) {
        self.fuse_controller
            .write(RvSize::Word, offset, val)
            .unwrap();
    }

    fn dai_status(&mut self) -> u32 {
        self.fc_read(OTP_STATUS)
    }

    /// DAI error code, read from the error code register at `DAI_ERR_CODE_INDEX`.
    fn dai_err_code(&self) -> u32 {
        self.fuse_controller
            .dai_error()
            .map_or(0, |error| error as u32)
    }

    /// The hardware reads the digests from the fuses when it comes out of reset.
    fn latch_digests(&mut self) -> Result<(), std::io::Error> {
        for (partition, digest) in fuses::OTP_PARTITIONS
            .iter()
            .zip(self.digests.chunks_exact_mut(2))
        {
            if let Some(offset) = partition.digest_offset {
                let partitions = self.partitions.borrow();
                for (word, fuse) in digest
                    .iter_mut()
                    .zip(partitions[offset..offset + 8].chunks_exact(4))
                {
                    *word = u32::from_le_bytes(fuse.try_into().unwrap());
                }
            }
        }
        self.save_to_file()
    }

    fn get_state(&self) -> OtpState {
        OtpState {
            partitions: self.partitions.borrow().clone(),
            digests: self.digests.to_vec(),
        }
    }

    fn load_state(&mut self, state: &OtpState) {
        *self.partitions.borrow_mut() = state.partitions.clone();
        self.digests.copy_from_slice(&state.digests);
    }

    fn read_from_file(&mut self) -> Result<(), std::io::Error> {
        if let Some(file) = &mut self.file {
            if file.metadata()?.len() > 0 {
                file.rewind()?;
                let state: OtpState = serde_json::from_reader(file)?;
                self.load_state(&state);
            }
        }
        Ok(())
    }

    fn save_to_file(&mut self) -> Result<(), std::io::Error> {
        let state = self.get_state();
        if let Some(file) = &mut self.file {
            file.rewind()?;
            serde_json::to_writer(file, &state)?;
        }
        Ok(())
    }

    fn digest_bytes(&self) -> Vec<u8> {
        self.digests
            .iter()
            .flat_map(|x| x.to_le_bytes().to_vec())
            .collect()
    }

    pub fn svn_to_bitmap(svn: u32) -> [u8; 16] {
        let n = if svn > 128 { 128 } else { svn };

        // Build a 128-bit value with the lowest `n` bits set.
        // Shifting by 128 is invalid, so handle that case explicitly.
        let val: u128 = if n == 0 {
            0
        } else if n == 128 {
            u128::MAX
        } else {
            (1u128 << n) - 1
        };

        val.to_le_bytes()
    }
}

/// Index of the error code register of the DAI. The DAI follows the
/// partitions (`DaiIdx` in the RTL).
const DAI_ERR_CODE_INDEX: usize = fuses::OTP_PARTITIONS.len();
// `read_err_code_rf_err_code_24` handles the register at `DAI_ERR_CODE_INDEX`.
const _: () = assert!(DAI_ERR_CODE_INDEX == 24);

/// PRESENT key that scrambles a partition, if any.
fn scramble_key(partition: usize) -> Option<u128> {
    let key = match partition {
        // UDS and field entropy
        1..=5 => partition - 1,
        // Lifecycle transition tokens
        7 => 6,
        // Vendor secrets
        13 => 5,
        _ => return None,
    };
    Some(caliptra_mcu_otp_digest::OTP_SCRAMBLE_KEYS[key])
}

impl caliptra_mcu_emulator_registers_generated::otp::OtpPeripheral for Otp {
    fn generated(&mut self) -> Option<&mut OtpGenerated> {
        Some(&mut self.generated)
    }

    fn read_otp_status(&mut self) -> ReadWriteRegister<u32, OtpStatus::Register> {
        self.flush_dai_log();
        self.dai_status().into()
    }

    fn read_direct_access_regwen(
        &mut self,
    ) -> ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::otp_ctrl::bits::DirectAccessRegwen::Register,
    > {
        self.fc_read(DIRECT_ACCESS_REGWEN).into()
    }

    fn write_direct_access_regwen(
        &mut self,
        val: ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::otp_ctrl::bits::DirectAccessRegwen::Register,
        >,
    ) {
        self.fc_write(DIRECT_ACCESS_REGWEN, val.reg.get());
    }

    fn write_direct_access_address(
        &mut self,
        val: ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::otp_ctrl::bits::DirectAccessAddress::Register,
        >,
    ) {
        self.fc_write(DIRECT_ACCESS_ADDRESS, val.reg.get());
    }

    fn read_direct_access_address(
        &mut self,
    ) -> ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::otp_ctrl::bits::DirectAccessAddress::Register,
    > {
        self.fc_read(DIRECT_ACCESS_ADDRESS).into()
    }

    fn write_direct_access_cmd(
        &mut self,
        val: ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::otp_ctrl::bits::DirectAccessCmd::Register,
        >,
    ) {
        self.flush_dai_log();
        let val = val.reg.get();
        if self.fc_read(DIRECT_ACCESS_REGWEN) != 0 {
            self.pending_log = DaiCmd::try_from(val).ok();
        }
        self.fc_write(DIRECT_ACCESS_CMD, val);
    }

    fn read_dai_rdata_rf_direct_access_rdata_0(&mut self) -> RvData {
        self.fc_read(DIRECT_ACCESS_RDATA_0)
    }

    fn read_dai_rdata_rf_direct_access_rdata_1(&mut self) -> RvData {
        self.fc_read(DIRECT_ACCESS_RDATA_1)
    }

    fn read_err_code_rf_err_code_24(
        &mut self,
    ) -> ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::otp_ctrl::bits::ErrCodeRegT::Register,
    > {
        self.dai_err_code().into()
    }

    fn read_dai_wdata_rf_direct_access_wdata_0(&mut self) -> RvData {
        self.fc_read(DIRECT_ACCESS_WDATA_0)
    }

    fn write_dai_wdata_rf_direct_access_wdata_0(&mut self, val: RvData) {
        self.fc_write(DIRECT_ACCESS_WDATA_0, val);
    }

    fn read_dai_wdata_rf_direct_access_wdata_1(&mut self) -> RvData {
        self.fc_read(DIRECT_ACCESS_WDATA_1)
    }

    fn write_dai_wdata_rf_direct_access_wdata_1(&mut self, val: RvData) {
        self.fc_write(DIRECT_ACCESS_WDATA_1, val);
    }

    #[cfg(hw_rev = "latest")]
    fn read_secret_digest_read_lock(
        &mut self,
    ) -> ReadWriteRegister<
        u32,
        caliptra_mcu_registers_generated::otp_ctrl::bits::SecretDigestReadLock::Register,
    > {
        self.fc_read(SECRET_DIGEST_READ_LOCK).into()
    }

    #[cfg(hw_rev = "latest")]
    fn write_secret_digest_read_lock(
        &mut self,
        val: ReadWriteRegister<
            u32,
            caliptra_mcu_registers_generated::otp_ctrl::bits::SecretDigestReadLock::Register,
        >,
    ) {
        self.fc_write(SECRET_DIGEST_READ_LOCK, val.reg.get());
    }

    #[cfg(hw_rev = "latest")]
    fn write_manuf_pk_hash_volatile_lock(&mut self, val: RvData) {
        self.generated.write_manuf_pk_hash_volatile_lock(val);
        if val & 1 != 0 {
            let start = fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_0.byte_offset;
            let end = fuses::OTP_CPTRA_CORE_PQC_KEY_TYPE_0.byte_offset
                + fuses::OTP_CPTRA_CORE_PQC_KEY_TYPE_0.byte_size;
            self.fuse_controller.lock_writes(start..end);
        }
    }

    #[cfg(hw_rev = "latest")]
    fn write_vendor_pk_hash_volatile_lock(&mut self, val: RvData) {
        self.generated.write_vendor_pk_hash_volatile_lock(val);
        // Production hash/PQC pairs are contiguous; bit 0 protects slot 1.
        let start = fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_1.byte_offset;
        let size = fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_2.byte_offset - start;
        for slot in (0..15).filter(|slot| val & (1 << slot) != 0) {
            let slot_start = start + slot * size;
            self.fuse_controller
                .lock_writes(slot_start..slot_start + size);
        }
    }

    /// Called by Bus::poll() to indicate that time has passed
    fn poll(&mut self) {
        if self.fips_zeroization_cmd.get() {
            self.fips_zeroization_cmd.set(false);
            let mut partitions = self.partitions.borrow_mut();
            let secret_ranges = [
                (
                    fuses::SECRET_MANUF_PARTITION_BYTE_OFFSET,
                    fuses::SECRET_MANUF_PARTITION_BYTE_SIZE,
                ),
                (
                    fuses::SECRET_PROD_PARTITION_0_BYTE_OFFSET,
                    fuses::SECRET_PROD_PARTITION_0_BYTE_SIZE,
                ),
                (
                    fuses::SECRET_PROD_PARTITION_1_BYTE_OFFSET,
                    fuses::SECRET_PROD_PARTITION_1_BYTE_SIZE,
                ),
                (
                    fuses::SECRET_PROD_PARTITION_2_BYTE_OFFSET,
                    fuses::SECRET_PROD_PARTITION_2_BYTE_SIZE,
                ),
                (
                    fuses::SECRET_PROD_PARTITION_3_BYTE_OFFSET,
                    fuses::SECRET_PROD_PARTITION_3_BYTE_SIZE,
                ),
                (
                    fuses::VENDOR_SECRET_PROD_PARTITION_BYTE_OFFSET,
                    fuses::VENDOR_SECRET_PROD_PARTITION_BYTE_SIZE,
                ),
            ];
            for (offset, size) in secret_ranges {
                let end = (offset + size).min(partitions.len());
                for byte in &mut partitions[offset..end] {
                    *byte = 0;
                }
            }
        }

        self.flush_dai_log();
    }

    /// Called by Bus::warm_reset() to reset the device.
    fn warm_reset(&mut self) {
        self.pending_log = None;
        self.fuse_controller.warm_reset();
        self.latch_digests().unwrap();
    }
}

/// Convert the slice to hardware format
fn swap_endianness(value: &mut [u8]) {
    for i in (0..value.len()).step_by(4) {
        value[i..i + 4].reverse();
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use caliptra_emu_bus::Clock;
    use caliptra_emu_periph::dma::{axi_root_bus::AxiRootBus, otp_fc::DaiError};
    use caliptra_emu_periph::{CaliptraRootBus, CaliptraRootBusArgs};
    use caliptra_mcu_emulator_registers_generated::otp::OtpPeripheral;
    use std::ops::{Deref, DerefMut};
    #[allow(unused_imports)]
    use tock_registers::interfaces::{Readable, Writeable};

    const HEK_RATCHET_SEED_SIZE: usize = 32;

    /// An OTP that is shared with a Caliptra whose CPU does not run.
    struct TestOtp {
        otp: Otp,
        clock: Rc<Clock>,
        caliptra: CaliptraRootBus,
    }

    impl TestOtp {
        fn new(args: OtpArgs) -> Result<Self, std::io::Error> {
            let clock = Rc::new(Clock::new());
            let caliptra = CaliptraRootBus::new(CaliptraRootBusArgs {
                clock: clock.clone(),
                fuse_partitions: Otp::fuse_partitions(),
                ..Default::default()
            });
            Ok(Self {
                otp: Otp::new(caliptra.fuse_controller(), args)?,
                clock,
                caliptra,
            })
        }

        /// Advance Caliptra's clock, which DAI commands run on, and poll.
        fn poll(&mut self) {
            self.clock
                .increment_and_process_timer_actions(100, &mut self.caliptra);
            self.otp.poll();
        }

        /// Write a fuse controller register over Caliptra's AXI bus.
        fn caliptra_write(&mut self, offset: RvAddr, val: RvData) {
            let addr = AxiRootBus::OTC_FC_OFFSET + u64::from(offset);
            self.caliptra
                .dma
                .axi
                .write(RvSize::Word, addr, val)
                .unwrap();
        }
    }

    impl Deref for TestOtp {
        type Target = Otp;

        fn deref(&self) -> &Otp {
            &self.otp
        }
    }

    impl DerefMut for TestOtp {
        fn deref_mut(&mut self) -> &mut Otp {
            &mut self.otp
        }
    }

    fn wait_dai_idle(otp: &mut TestOtp) {
        for _ in 0..100 {
            otp.poll();
            if otp.dai_status() & OtpStatus::DaiIdle::SET.value != 0 {
                return;
            }
        }
        panic!("DAI is stuck");
    }

    #[test]
    fn test_mcu_sees_fuses_programmed_by_caliptra() {
        let mut otp = TestOtp::new(OtpArgs::default()).unwrap();
        let fe = fuses::SECRET_PROD_PARTITION_0_BYTE_OFFSET as u32;
        otp.caliptra_write(DIRECT_ACCESS_WDATA_0, 0x1234);
        otp.caliptra_write(DIRECT_ACCESS_WDATA_1, 0x5678);
        otp.caliptra_write(DIRECT_ACCESS_ADDRESS, fe);
        otp.caliptra_write(DIRECT_ACCESS_CMD, DaiCmd::Write as u32);
        // Caliptra's command also makes the DAI busy for the MCU.
        assert_eq!(otp.dai_status(), OtpStatus::DaiIdle::CLEAR.value);
        wait_dai_idle(&mut otp);
        otp.caliptra_write(DIRECT_ACCESS_CMD, DaiCmd::Digest as u32);
        wait_dai_idle(&mut otp);

        assert_eq!(dai_read_pair(&mut otp, fe), (0x1234, 0x5678));
        assert_ne!(dai_read_pair(&mut otp, fe + 8), (0, 0));
    }

    /// caliptra-mcu-sw#2455
    #[test]
    fn test_direct_access_regwen() {
        let mut otp = TestOtp::new(OtpArgs::default()).unwrap();
        let addr = fuses::VENDOR_TEST_PARTITION_BYTE_OFFSET;
        assert_eq!(otp.read_direct_access_regwen().reg.get(), 1);

        otp.caliptra_write(DIRECT_ACCESS_REGWEN, 0);
        otp.write_direct_access_regwen(1u32.into());
        assert_eq!(otp.read_direct_access_regwen().reg.get(), 0);
        dai_write(&mut otp, addr as u32, 1);
        assert_eq!(otp.partitions.borrow()[addr], 0);

        otp.warm_reset();
        assert_eq!(otp.read_direct_access_regwen().reg.get(), 1);
        dai_write(&mut otp, addr as u32, 1);
        assert_eq!(otp.partitions.borrow()[addr], 1);
    }

    #[test]
    fn test_dai_log() {
        let mut otp = TestOtp::new(OtpArgs::default()).unwrap();
        let log = otp.enable_dai_log();
        let addr = fuses::VENDOR_TEST_PARTITION_BYTE_OFFSET as u32;
        dai_write(&mut otp, addr, 0xf);
        dai_write(&mut otp, addr, 0x1);
        assert_eq!(dai_read(&mut otp, addr), 0xf);
        assert_eq!(
            *log.borrow(),
            [
                format!("DAI WR  @ 0x{addr:04x}: data=0x00000000_0000000f"),
                format!("DAI WR  @ 0x{addr:04x}: data=0x00000000_00000001 (MacroWriteBlankError)"),
                format!("DAI RD  @ 0x{addr:04x}: data=0x00000000_0000000f"),
            ]
        );
    }

    #[test]
    fn preserves_raw_soc_manifest_svn_limits_unless_overridden() {
        let offset = fuses::OTP_CPTRA_CORE_SOC_MANIFEST_MAX_SVN.byte_offset;
        let mut raw = vec![0; fuses::LIFE_CYCLE_BYTE_OFFSET + fuses::LIFE_CYCLE_BYTE_SIZE];
        raw[offset] = 7;
        let preserved = TestOtp::new(OtpArgs {
            raw_memory: Some(raw.clone()),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(preserved.partitions.borrow()[offset], 7);
        let overridden = TestOtp::new(OtpArgs {
            raw_memory: Some(raw),
            soc_manifest_max_svn: Some(0),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(overridden.partitions.borrow()[offset], 0);
        let default = TestOtp::new(OtpArgs::default()).unwrap();
        assert_eq!(default.partitions.borrow()[offset], 0);
    }

    #[test]
    fn test_soc_manifest_svn_initialization_preserves_runtime_svn() {
        let otp = TestOtp::new(OtpArgs {
            soc_manifest_svn: Some(9),
            soc_manifest_max_svn: Some(13),
            ..Default::default()
        })
        .unwrap();
        let partitions = otp.partitions.borrow();
        let runtime = fuses::OTP_CPTRA_CORE_RUNTIME_SVN.byte_offset;
        let soc = fuses::OTP_CPTRA_CORE_SOC_MANIFEST_SVN.byte_offset;
        let maximum = fuses::OTP_CPTRA_CORE_SOC_MANIFEST_MAX_SVN.byte_offset;
        assert_eq!(&partitions[runtime..runtime + 16], &[0; 16]);
        assert_eq!(&partitions[soc..soc + 16], &Otp::svn_to_bitmap(9));
        assert_eq!(&partitions[maximum..maximum + 4], &13u32.to_le_bytes());
    }

    #[test]
    fn test_bootup() {
        let mut otp = TestOtp::new(OtpArgs {
            vendor_pqc_type: Some(FwVerificationPqcKeyType::MLDSA),
            ..Default::default()
        })
        .unwrap();
        // simulate post-bootup flow
        assert_eq!(otp.dai_status(), OtpStatus::DaiIdle::SET.value);
        otp.write_integrity_check_period(0x3_FFFFu32);
        otp.write_consistency_check_period(0x3FF_FFFFu32);
        otp.write_check_timeout(0b10_0000u32);
        otp.write_check_regwen(0u32.into());
        // one-off integrity check
        otp.write_check_trigger(0b11u32.into());
        // simulate post-bootup flow
        assert_eq!(otp.dai_status(), OtpStatus::DaiIdle::SET.value);
        otp.write_integrity_check_period(0x3_FFFFu32);
        otp.write_consistency_check_period(0x3FF_FFFFu32);
        otp.write_check_timeout(0b10_0000u32);
        otp.write_check_regwen(0u32.into());
        // one-off integrity check
        otp.write_check_trigger(0b11u32.into());

        // assert_eq!(
        //     Status::CHECK_PENDING::SET.value,
        //     otp.status.reg.read(Status::CHECK_PENDING)
        // );
        // disable integrity checks
        otp.write_check_trigger_regwen(0u32.into());
        // block read access to the SW managed partitions
        otp.write_vendor_test_partition_read_lock(0u32.into());
    }

    #[test]
    fn test_idevid_manufacturer_serial_number_provisioning() {
        const SERIAL_NUMBER_OFFSET: usize = 12 * size_of::<u32>();
        let start =
            fuses::OTP_CPTRA_CORE_IDEVID_CERT_IDEVID_ATTR.byte_offset + SERIAL_NUMBER_OFFSET;
        let serial_number = [0xA5; 16];

        let otp = TestOtp::new(OtpArgs {
            idevid_manufacturer_serial_number: Some(serial_number),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(&otp.partitions.borrow()[start..start + 16], &serial_number);

        let mut raw_memory = vec![0u8; TOTAL_SIZE];
        raw_memory[start..start + 16].fill(0x5A);
        let otp = TestOtp::new(OtpArgs {
            raw_memory: Some(raw_memory),
            idevid_manufacturer_serial_number: Some(serial_number),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(&otp.partitions.borrow()[start..start + 16], &[0x5A; 16]);
    }

    #[test]
    fn test_write_and_read() {
        let mut otp = TestOtp::new(OtpArgs {
            vendor_pqc_type: Some(FwVerificationPqcKeyType::MLDSA),
            ..Default::default()
        })
        .unwrap();

        // Only write the data portion (32-bit granule). The last 8 bytes are
        // the digest field which uses 64-bit granule and different addressing.
        let data_words = (fuses::VENDOR_TEST_PARTITION_BYTE_SIZE - 8) / 4;

        // write the vendor partition data area
        assert_eq!(otp.dai_status(), OtpStatus::DaiIdle::SET.value);
        for i in 0..data_words {
            otp.write_dai_wdata_rf_direct_access_wdata_0(i as u32);
            otp.write_direct_access_address(
                ((fuses::VENDOR_TEST_PARTITION_BYTE_OFFSET + i * 4) as u32).into(),
            );
            otp.write_direct_access_cmd(2u32.into());
            // wait for idle
            assert_eq!(otp.dai_status(), OtpStatus::DaiIdle::CLEAR.value);
            for _ in 0..1000 {
                if otp.dai_status() & OtpStatus::DaiIdle::SET.value != 0 {
                    break;
                }
                otp.poll();
            }
            // check that we are idle with no errors
            assert_eq!(otp.dai_status(), OtpStatus::DaiIdle::SET.value);
        }

        // read the vendor partition data area
        assert_eq!(otp.dai_status(), OtpStatus::DaiIdle::SET.value);
        for i in 0..data_words {
            otp.write_direct_access_address(
                ((fuses::VENDOR_TEST_PARTITION_BYTE_OFFSET + i * 4) as u32).into(),
            );
            otp.write_direct_access_cmd(1u32.into());
            // wait for idle
            assert_eq!(otp.dai_status(), OtpStatus::DaiIdle::CLEAR.value);
            for _ in 0..1000 {
                if otp.dai_status() & OtpStatus::DaiIdle::SET.value != 0 {
                    break;
                }
                otp.poll();
            }
            // check that we are idle with no errors
            assert_eq!(otp.dai_status(), OtpStatus::DaiIdle::SET.value);
            // read the data
            let data = otp.read_dai_rdata_rf_direct_access_rdata_0();
            assert_eq!(data, i as u32);
        }
    }

    #[test]
    fn test_digest() {
        let mut otp = TestOtp::new(OtpArgs::default()).unwrap();
        let addr = fuses::SW_TEST_UNLOCK_PARTITION_BYTE_OFFSET as u32;
        dai_write(&mut otp, addr, 0x1234);
        otp.write_direct_access_address(addr.into());
        otp.write_direct_access_cmd((DaiCmd::Digest as u32).into());
        wait_dai_idle(&mut otp);
        assert_eq!(otp.dai_err_code(), 0);

        let digest_offset = fuses::SW_TEST_UNLOCK_PARTITION.digest_offset.unwrap() as u32;
        let digest = dai_read_pair(&mut otp, digest_offset);
        assert_ne!(digest, (0, 0));
        // The digest registers are only updated on reset.
        assert_eq!(otp.digests[..2], [0, 0]);
        otp.warm_reset();
        assert_eq!(otp.digests[..2], [digest.0, digest.1]);

        // Software has to compute and write the digest of this partition.
        otp.write_direct_access_address((fuses::VENDOR_TEST_PARTITION_BYTE_OFFSET as u32).into());
        otp.write_direct_access_cmd((DaiCmd::Digest as u32).into());
        wait_dai_idle(&mut otp);
        assert_eq!(otp.dai_err_code(), DaiError::AccessError as u32);
    }

    /// Write-then-rewrite: writing the same value should succeed (no blank error),
    /// but writing a value that would clear bits should fail with MacroWriteBlankError.
    #[test]
    fn test_blank_check() {
        let mut otp = TestOtp::new(OtpArgs {
            vendor_pqc_type: Some(FwVerificationPqcKeyType::MLDSA),
            ..Default::default()
        })
        .unwrap();
        let addr = fuses::VENDOR_TEST_PARTITION_BYTE_OFFSET as u32;

        // First write: 0xFF00_FF00 should succeed on blank OTP
        otp.write_dai_wdata_rf_direct_access_wdata_0(0xFF00_FF00);
        otp.write_direct_access_address(addr.into());
        otp.write_direct_access_cmd(2u32.into());
        wait_dai_idle(&mut otp);
        assert_eq!(
            otp.dai_status(),
            OtpStatus::DaiIdle::SET.value,
            "first write should succeed"
        );
        assert_eq!(otp.dai_err_code(), 0);

        // Re-write same value: should succeed (OR produces same result)
        otp.write_dai_wdata_rf_direct_access_wdata_0(0xFF00_FF00);
        otp.write_direct_access_address(addr.into());
        otp.write_direct_access_cmd(2u32.into());
        wait_dai_idle(&mut otp);
        assert_eq!(
            otp.dai_status(),
            OtpStatus::DaiIdle::SET.value,
            "rewrite of same value should succeed"
        );
        assert_eq!(otp.dai_err_code(), 0);

        // Write superset: should succeed (only setting more bits)
        otp.write_dai_wdata_rf_direct_access_wdata_0(0xFFFF_FFFF);
        otp.write_direct_access_address(addr.into());
        otp.write_direct_access_cmd(2u32.into());
        wait_dai_idle(&mut otp);
        assert_eq!(
            otp.dai_status(),
            OtpStatus::DaiIdle::SET.value,
            "writing superset should succeed"
        );
        assert_eq!(otp.dai_err_code(), 0);

        // Write value that would clear bits: should fail
        otp.write_dai_wdata_rf_direct_access_wdata_0(0x0000_0001);
        otp.write_direct_access_address(addr.into());
        otp.write_direct_access_cmd(2u32.into());
        wait_dai_idle(&mut otp);
        assert_ne!(
            otp.dai_status() & OtpStatus::DaiError::SET.value,
            0,
            "clearing bits should produce DaiError"
        );
        assert_eq!(otp.dai_err_code(), DaiError::MacroWriteBlankError as u32);
        assert_eq!(otp.dai_err_code(), DaiError::MacroWriteBlankError as u32);
    }

    /// A failed DAI command reports its error code in the register that
    /// follows those of the partitions.
    #[test]
    fn test_dai_err_code_register() {
        use caliptra_emu_bus::Bus;
        use caliptra_emu_types::RvSize;
        use caliptra_mcu_emulator_registers_generated::otp::OtpBus;
        use caliptra_mcu_registers_generated::otp_ctrl::regs::OtpCtrl;

        let mut otp = TestOtp::new(OtpArgs::default()).unwrap();
        let addr = fuses::VENDOR_TEST_PARTITION_BYTE_OFFSET as u32;
        dai_write(&mut otp, addr, 0xf);
        // Clearing a set bit fails the blank check.
        dai_write(&mut otp, addr, 0x1);

        let mut bus = OtpBus {
            periph: Box::new(otp.otp),
        };
        let partition_0 = std::mem::offset_of!(OtpCtrl, err_code_rf_err_code_0) as u32;
        let dai = partition_0 + 4 * DAI_ERR_CODE_INDEX as u32;
        assert_eq!(
            bus.read(RvSize::Word, dai),
            Ok(DaiError::MacroWriteBlankError as u32)
        );
        assert_eq!(bus.read(RvSize::Word, partition_0), Ok(0));
    }

    /// A DAI error stays until the next command.
    #[test]
    fn test_dai_error_is_kept_until_next_command() {
        let mut otp = TestOtp::new(OtpArgs::default()).unwrap();
        let addr = fuses::VENDOR_TEST_PARTITION_BYTE_OFFSET as u32;
        dai_write(&mut otp, addr, 0xf);
        dai_write(&mut otp, addr, 0x1);

        otp.poll();
        assert_eq!(otp.dai_err_code(), DaiError::MacroWriteBlankError as u32);
        assert_eq!(
            otp.dai_status(),
            OtpStatus::DaiIdle::SET.value | OtpStatus::DaiError::SET.value
        );

        assert_eq!(dai_read(&mut otp, addr), 0xf);
        assert_eq!(otp.dai_err_code(), 0);
        assert_eq!(otp.dai_status(), OtpStatus::DaiIdle::SET.value);
    }

    #[test]
    #[cfg(hw_rev = "latest")]
    fn test_vendor_pk_hash_volatile_lock_enforces_dai_writes() {
        for (slot, hash, pqc) in [
            (
                0,
                fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_0,
                fuses::OTP_CPTRA_CORE_PQC_KEY_TYPE_0,
            ),
            (
                1,
                fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_1,
                fuses::OTP_CPTRA_CORE_PQC_KEY_TYPE_1,
            ),
            (
                8,
                fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_8,
                fuses::OTP_CPTRA_CORE_PQC_KEY_TYPE_8,
            ),
            (
                15,
                fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_15,
                fuses::OTP_CPTRA_CORE_PQC_KEY_TYPE_15,
            ),
        ] {
            let mut otp = TestOtp::new(OtpArgs::default()).unwrap();
            let addresses = [
                hash.byte_offset,
                hash.byte_offset + hash.byte_size - 4,
                pqc.byte_offset,
            ];
            for addr in addresses {
                dai_write(&mut otp, addr as u32, 1);
                assert_eq!(otp.dai_err_code(), 0);
            }
            if slot == 0 {
                otp.write_manuf_pk_hash_volatile_lock(1);
                otp.write_manuf_pk_hash_volatile_lock(0);
            } else {
                otp.write_vendor_pk_hash_volatile_lock(1 << (slot - 1));
                otp.write_vendor_pk_hash_volatile_lock(0);
            }

            let original = otp.partitions.borrow().clone();
            for addr in addresses {
                dai_write(&mut otp, addr as u32, 3);
                assert_eq!(
                    otp.dai_err_code(),
                    DaiError::AccessError as u32,
                    "slot {slot}, addr {addr:#x}"
                );
                assert_eq!(
                    otp.dai_status(),
                    OtpStatus::DaiIdle::SET.value | OtpStatus::DaiError::SET.value,
                );
                assert_eq!(*otp.partitions.borrow(), original);
                otp.poll();
                assert_eq!(otp.dai_err_code(), DaiError::AccessError as u32);
                assert_eq!(dai_read(&mut otp, addr as u32), 1);
                assert_eq!(otp.dai_err_code(), 0);
                assert_eq!(otp.dai_status(), OtpStatus::DaiIdle::SET.value);
            }
            for addr in [hash.byte_offset - 4, pqc.byte_offset + pqc.byte_size] {
                dai_write(&mut otp, addr as u32, 3);
                assert_eq!(otp.dai_err_code(), 0, "neighbor of slot {slot}: {addr:#x}");
                assert_eq!(dai_read(&mut otp, addr as u32), 3);
            }
        }
    }

    #[test]
    #[cfg(hw_rev = "latest")]
    fn test_vendor_pk_hash_lock_banks_are_independent() {
        let mut otp = TestOtp::new(OtpArgs::default()).unwrap();
        otp.write_manuf_pk_hash_volatile_lock(1 << 31);
        otp.write_vendor_pk_hash_volatile_lock((1 << 31) | 1);

        let manuf = fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_0.byte_offset as u32;
        dai_write(&mut otp, manuf, 1);
        assert_eq!(otp.dai_err_code(), 0);
        assert_eq!(dai_read(&mut otp, manuf), 1);

        otp.write_manuf_pk_hash_volatile_lock(1);
        dai_write(&mut otp, manuf, 3);
        assert_eq!(otp.dai_err_code(), DaiError::AccessError as u32);

        let unlocked = fuses::OTP_CPTRA_CORE_VENDOR_PK_HASH_2.byte_offset as u32;
        dai_write(&mut otp, unlocked, 1);
        assert_eq!(otp.dai_err_code(), 0);
        assert_eq!(dai_read(&mut otp, unlocked), 1);
    }

    /// Helper: DAI write a 32-bit value at the given byte address.
    fn dai_write(otp: &mut TestOtp, addr: u32, val: u32) {
        otp.write_dai_wdata_rf_direct_access_wdata_0(val);
        otp.write_direct_access_address(addr.into());
        otp.write_direct_access_cmd(2u32.into());
        for _ in 0..100 {
            otp.poll();
            if otp.dai_status() & OtpStatus::DaiIdle::SET.value != 0 {
                break;
            }
        }
    }

    /// Helper: DAI write both data registers at the given byte address.
    fn dai_write_pair(otp: &mut TestOtp, addr: u32, lo: u32, hi: u32) {
        otp.write_dai_wdata_rf_direct_access_wdata_0(lo);
        otp.write_dai_wdata_rf_direct_access_wdata_1(hi);
        otp.write_direct_access_address(addr.into());
        otp.write_direct_access_cmd(2u32.into());
        for _ in 0..100 {
            otp.poll();
            if otp.dai_status() & OtpStatus::DaiIdle::SET.value != 0 {
                break;
            }
        }
    }

    /// Helper: DAI read both data registers from the given byte address.
    fn dai_read_pair(otp: &mut TestOtp, addr: u32) -> (u32, u32) {
        otp.write_direct_access_address(addr.into());
        otp.write_direct_access_cmd(1u32.into());
        for _ in 0..100 {
            otp.poll();
            if otp.dai_status() & OtpStatus::DaiIdle::SET.value != 0 {
                break;
            }
        }
        (
            otp.read_dai_rdata_rf_direct_access_rdata_0(),
            otp.read_dai_rdata_rf_direct_access_rdata_1(),
        )
    }

    /// Helper: DAI read a 32-bit value from the given byte address.
    fn dai_read(otp: &mut TestOtp, addr: u32) -> u32 {
        dai_read_pair(otp, addr).0
    }

    #[test]
    fn test_hek_digest_and_zer_reads_use_64bit_granules() {
        let digest = 0x1122_3344_5566_7788u64;
        let zer_marker = 0x99aa_bbcc_ddee_ff00u64;
        let hek_partition_offset = fuses::CPTRA_SS_LOCK_HEK_PROD_0.byte_offset;
        let digest_offset = hek_partition_offset + HEK_RATCHET_SEED_SIZE;
        let zer_offset = digest_offset + 8;
        let mut raw_memory = vec![0u8; fuses::LIFE_CYCLE_BYTE_OFFSET + fuses::LIFE_CYCLE_BYTE_SIZE];
        raw_memory[digest_offset..digest_offset + 8].copy_from_slice(&digest.to_le_bytes());
        raw_memory[zer_offset..zer_offset + 8].copy_from_slice(&zer_marker.to_le_bytes());

        let mut otp = TestOtp::new(OtpArgs {
            raw_memory: Some(raw_memory),
            ..Default::default()
        })
        .unwrap();

        let (digest_lo, digest_hi) = dai_read_pair(&mut otp, digest_offset as u32);
        assert_eq!(digest_lo, digest as u32);
        assert_eq!(digest_hi, (digest >> 32) as u32);
        let digest_upper_word = dai_read(&mut otp, (digest_offset + 4) as u32);
        assert_eq!(
            digest_upper_word, digest_lo,
            "word reads into the upper half of a HEK digest granule must align to the 64-bit granule"
        );
        assert_ne!(
            digest_upper_word,
            (digest >> 32) as u32,
            "old 32-bit read_data-style reads must not reconstruct the HEK digest correctly"
        );

        let (zer_lo, zer_hi) = dai_read_pair(&mut otp, zer_offset as u32);
        assert_eq!(zer_lo, zer_marker as u32);
        assert_eq!(zer_hi, (zer_marker >> 32) as u32);
        let zer_upper_word = dai_read(&mut otp, (zer_offset + 4) as u32);
        assert_eq!(
            zer_upper_word, zer_lo,
            "word reads into the upper half of a HEK ZER granule must align to the 64-bit granule"
        );
        assert_ne!(
            zer_upper_word,
            (zer_marker >> 32) as u32,
            "old 32-bit read_data-style reads must not reconstruct the HEK ZER marker correctly"
        );
    }

    #[test]
    fn test_hek_digest_and_zer_writes_use_64bit_granules() {
        let digest = 0x1122_3344_5566_7788u64;
        let zer_marker = 0x99aa_bbcc_ddee_ff00u64;
        let hek_partition_offset = fuses::CPTRA_SS_LOCK_HEK_PROD_0.byte_offset;
        let seed_word_offset = hek_partition_offset + 4;
        let digest_offset = hek_partition_offset + HEK_RATCHET_SEED_SIZE;
        let zer_offset = digest_offset + 8;
        let mut otp = TestOtp::new(OtpArgs::default()).unwrap();

        dai_write(&mut otp, seed_word_offset as u32, 0xa5a5_5a5a);
        assert_eq!(dai_read(&mut otp, seed_word_offset as u32), 0xa5a5_5a5a);

        dai_write_pair(
            &mut otp,
            digest_offset as u32,
            digest as u32,
            (digest >> 32) as u32,
        );
        assert_eq!(otp.dai_err_code(), 0);
        assert_eq!(
            dai_read_pair(&mut otp, digest_offset as u32),
            (digest as u32, (digest >> 32) as u32)
        );

        dai_write_pair(
            &mut otp,
            zer_offset as u32,
            zer_marker as u32,
            (zer_marker >> 32) as u32,
        );
        assert_eq!(otp.dai_err_code(), 0);
        assert_eq!(
            dai_read_pair(&mut otp, zer_offset as u32),
            (zer_marker as u32, (zer_marker >> 32) as u32)
        );
    }

    #[test]
    fn test_secret_partition_scrambling() {
        let mut otp = TestOtp::new(OtpArgs::default()).unwrap();

        // Write a known 64-bit value to the secret_manuf_partition via DAI
        let addr = fuses::SECRET_MANUF_PARTITION_BYTE_OFFSET;
        let plaintext_lo: u32 = 0xDEADBEEF;
        let plaintext_hi: u32 = 0xCAFEBABE;

        // DAI 64-bit write
        otp.write_dai_wdata_rf_direct_access_wdata_0(plaintext_lo);
        otp.write_dai_wdata_rf_direct_access_wdata_1(plaintext_hi);
        otp.write_direct_access_address((addr as u32).into());
        otp.write_direct_access_cmd(2u32.into()); // write command
        for _ in 0..1000 {
            if otp.dai_status() & OtpStatus::DaiIdle::SET.value != 0 {
                break;
            }
            otp.poll();
        }
        assert_eq!(otp.dai_status(), OtpStatus::DaiIdle::SET.value);

        // Read raw memory (bypassing DAI) to verify scrambled storage
        let (raw_lo, raw_hi) = {
            let raw = otp.partitions.borrow();
            let lo = u32::from_le_bytes(raw[addr..addr + 4].try_into().unwrap());
            let hi = u32::from_le_bytes(raw[addr + 4..addr + 8].try_into().unwrap());
            (lo, hi)
        };

        // The raw data should NOT equal the plaintext (it should be scrambled)
        let plaintext_u64 = ((plaintext_hi as u64) << 32) | plaintext_lo as u64;
        let raw_u64 = ((raw_hi as u64) << 32) | raw_lo as u64;
        assert_ne!(
            raw_u64, plaintext_u64,
            "Raw OTP data should be scrambled, not plaintext"
        );

        // Verify that otp_scramble produces the same result
        let expected_scrambled = caliptra_mcu_otp_digest::otp_scramble(
            plaintext_u64,
            caliptra_mcu_otp_digest::OTP_SCRAMBLE_KEYS[0],
        );
        assert_eq!(
            raw_u64, expected_scrambled,
            "Raw OTP data should match otp_scramble output"
        );

        // Read back through DAI and verify we get plaintext
        otp.write_direct_access_address((addr as u32).into());
        otp.write_direct_access_cmd(1u32.into()); // read command
        for _ in 0..1000 {
            if otp.dai_status() & OtpStatus::DaiIdle::SET.value != 0 {
                break;
            }
            otp.poll();
        }
        assert_eq!(otp.dai_status(), OtpStatus::DaiIdle::SET.value);

        let read_lo = otp.read_dai_rdata_rf_direct_access_rdata_0();
        let read_hi = otp.read_dai_rdata_rf_direct_access_rdata_1();
        assert_eq!(read_lo, plaintext_lo, "DAI read lo should return plaintext");
        assert_eq!(read_hi, plaintext_hi, "DAI read hi should return plaintext");
    }

    #[test]
    fn test_mcu_runtime_svn_otp_provisioning() {
        #[cfg(hw_capability = "mcu-rt-svn-fuse")]
        {
            let otp = TestOtp::new(OtpArgs {
                mcu_runtime_svn: Some(37),
                ..Default::default()
            })
            .unwrap();
            let start = fuses::OTP_MCU_RUNTIME_SVN.byte_offset;
            let len = fuses::OTP_MCU_RUNTIME_SVN.byte_size;
            assert_eq!(
                &otp.partitions.borrow()[start..start + len],
                &Otp::svn_to_bitmap(37)
            );

            let err = TestOtp::new(OtpArgs {
                mcu_runtime_svn: Some(129),
                ..Default::default()
            })
            .err()
            .expect("SVN > 128 should fail");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        }
        #[cfg(not(hw_capability = "mcu-rt-svn-fuse"))]
        {
            let err = TestOtp::new(OtpArgs {
                mcu_runtime_svn: Some(1),
                ..Default::default()
            })
            .err()
            .expect("MCU runtime SVN should be unsupported on 2.1");
            assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        }
    }
}
