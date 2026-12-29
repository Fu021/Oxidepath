//! The packet filters behind `strict-route`. They keep other programs from reaching the network
//! past the TUN, which Windows otherwise allows to programs that bind to another adapter.

use std::{io, os::windows::ffi::OsStrExt, ptr};

use windows_sys::{
    Win32::{
        Foundation::HANDLE,
        NetworkManagement::WindowsFilteringPlatform::{
            FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_ARRAY16, FWP_BYTE_ARRAY16_TYPE,
            FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0,
            FWP_MATCH_EQUAL, FWP_UINT8, FWP_UINT16, FWP_UINT32, FWP_VALUE0, FWP_VALUE0_0,
            FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID, FWPM_CONDITION_INTERFACE_INDEX,
            FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL,
            FWPM_CONDITION_IP_REMOTE_ADDRESS, FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0,
            FWPM_FILTER_CONDITION0, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FWPM_FILTER0,
            FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0, FWPM_SUBLAYER0, FwpmEngineClose0,
            FwpmEngineOpen0, FwpmFilterAdd0, FwpmFreeMemory0, FwpmGetAppIdFromFileName0,
            FwpmSubLayerAdd0,
        },
        System::Rpc::RPC_C_AUTHN_DEFAULT,
    },
    core::GUID,
};

use super::Config;
use crate::{
    config::LogLevel,
    egress::{check, wide},
    logging,
};

/// The ICMP type and code of a filter are stored where other protocols have their ports.
const ICMP_TYPE: GUID = FWPM_CONDITION_IP_LOCAL_PORT;
const ICMP_CODE: GUID = FWPM_CONDITION_IP_REMOTE_PORT;
const ICMPV6: u8 = 58;
const ALL_ROUTERS: [u8; 16] = [0xff, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

/// The filters end with this session, even if the process is killed.
pub(super) struct Filters(HANDLE);

// SAFETY: the handle belongs to the process and may be used from any thread.
unsafe impl Send for Filters {}
unsafe impl Sync for Filters {}

impl Drop for Filters {
    fn drop(&mut self) {
        // SAFETY: the handle is open and not used afterwards.
        unsafe { FwpmEngineClose0(self.0) };
    }
}

struct Filter<'a> {
    name: &'a str,
    ipv6: bool,
    permit: bool,
    weight: u8,
    flags: u32,
    conditions: &'a mut [FWPM_FILTER_CONDITION0],
}

fn condition(field: GUID, kind: i32, value: FWP_CONDITION_VALUE0_0) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 {
        fieldKey: field,
        matchType: FWP_MATCH_EQUAL,
        conditionValue: FWP_CONDITION_VALUE0 {
            r#type: kind,
            Anonymous: value,
        },
    }
}

/// The identifier Windows gives to the program file, released when dropped.
struct Program(*mut FWP_BYTE_BLOB);

impl Program {
    fn current() -> io::Result<Self> {
        let path = std::env::current_exe()?;
        let path = path
            .as_os_str()
            .encode_wide()
            .chain([0])
            .collect::<Vec<_>>();
        let mut identifier = ptr::null_mut();
        // SAFETY: the path is NUL-terminated, and the result is released on drop.
        check(unsafe { FwpmGetAppIdFromFileName0(path.as_ptr(), &mut identifier) })?;
        Ok(Self(identifier))
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        // SAFETY: the pointer came from the filtering platform and is not used afterwards.
        unsafe { FwpmFreeMemory0((&raw mut self.0).cast()) };
    }
}

impl Filters {
    pub(super) fn install(config: &Config, index: u32) -> io::Result<Self> {
        let session = FWPM_SESSION0 {
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            ..Default::default()
        };
        let mut engine = ptr::null_mut();
        // SAFETY: the session is valid, and the handle is closed on drop.
        check(unsafe {
            FwpmEngineOpen0(
                ptr::null(),
                RPC_C_AUTHN_DEFAULT as u32,
                ptr::null(),
                &session,
                &mut engine,
            )
        })?;
        let filters = Self(engine);
        let layer = GUID::from_u128(uuid::Uuid::new_v4().as_u128());
        let mut name = wide("Oxidepath");
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: layer,
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: ptr::null_mut(),
            },
            weight: u16::MAX,
            ..Default::default()
        };
        // SAFETY: the engine is open, and the sublayer and its name are valid.
        check(unsafe { FwpmSubLayerAdd0(engine, &sublayer, ptr::null_mut()) })?;

        let program = Program::current()?;
        for ipv6 in [false, true] {
            filters.add(
                &layer,
                Filter {
                    name: "allow the proxy itself",
                    ipv6,
                    permit: true,
                    weight: 13,
                    flags: FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT,
                    conditions: &mut [condition(
                        FWPM_CONDITION_ALE_APP_ID,
                        FWP_BYTE_BLOB_TYPE,
                        FWP_CONDITION_VALUE0_0 {
                            byteBlob: program.0,
                        },
                    )],
                },
            )?;
        }
        if config.ipv6.is_empty() {
            let mut routers = FWP_BYTE_ARRAY16 {
                byteArray16: ALL_ROUTERS,
            };
            for (name, kind, conditions) in [
                ("allow router solicitation", 133, 4),
                ("allow neighbor solicitation", 135, 3),
                ("allow neighbor advertisement", 136, 3),
            ] {
                let mut all = [
                    condition(
                        FWPM_CONDITION_IP_PROTOCOL,
                        FWP_UINT8,
                        FWP_CONDITION_VALUE0_0 { uint8: ICMPV6 },
                    ),
                    condition(
                        ICMP_TYPE,
                        FWP_UINT16,
                        FWP_CONDITION_VALUE0_0 { uint16: kind },
                    ),
                    condition(ICMP_CODE, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: 0 }),
                    condition(
                        FWPM_CONDITION_IP_REMOTE_ADDRESS,
                        FWP_BYTE_ARRAY16_TYPE,
                        FWP_CONDITION_VALUE0_0 {
                            byteArray16: &mut routers,
                        },
                    ),
                ];
                filters.add(
                    &layer,
                    Filter {
                        name,
                        ipv6: true,
                        permit: true,
                        weight: 13,
                        flags: 0,
                        conditions: &mut all[..conditions],
                    },
                )?;
            }
            filters.add(
                &layer,
                Filter {
                    name: "block IPv6",
                    ipv6: true,
                    permit: false,
                    weight: 12,
                    flags: 0,
                    conditions: &mut [],
                },
            )?;
        }
        // Even without a built-in resolver, strict routing must keep DNS on the TUN.
        let block_external_dns = config.dns_mode_or_default() == "hijack";
        for (ipv6, used) in [
            (false, !config.ipv4.is_empty()),
            (true, !config.ipv6.is_empty()),
        ] {
            if used {
                filters.add(
                    &layer,
                    Filter {
                        name: "allow the TUN",
                        ipv6,
                        permit: true,
                        weight: 11,
                        flags: 0,
                        conditions: &mut [condition(
                            FWPM_CONDITION_INTERFACE_INDEX,
                            FWP_UINT32,
                            FWP_CONDITION_VALUE0_0 { uint32: index },
                        )],
                    },
                )?;
            }
            if block_external_dns {
                filters.add(
                    &layer,
                    Filter {
                        name: "block DNS outside the TUN",
                        ipv6,
                        permit: false,
                        weight: 10,
                        flags: 0,
                        conditions: &mut [condition(
                            FWPM_CONDITION_IP_REMOTE_PORT,
                            FWP_UINT16,
                            FWP_CONDITION_VALUE0_0 { uint16: 53 },
                        )],
                    },
                )?;
            }
        }
        if block_external_dns && !config.system_dns {
            logging::print(
                LogLevel::Warning,
                "[TUN] strict-route blocks DNS outside the TUN, but the TUN has no DNS server. \
                 Check dns.enable and the TUN address range",
            );
        }
        Ok(filters)
    }

    fn add(&self, layer: &GUID, filter: Filter<'_>) -> io::Result<()> {
        let mut name = wide(&format!("Oxidepath: {}", filter.name));
        let description = FWPM_FILTER0 {
            displayData: FWPM_DISPLAY_DATA0 {
                name: name.as_mut_ptr(),
                description: ptr::null_mut(),
            },
            flags: filter.flags,
            layerKey: if filter.ipv6 {
                FWPM_LAYER_ALE_AUTH_CONNECT_V6
            } else {
                FWPM_LAYER_ALE_AUTH_CONNECT_V4
            },
            subLayerKey: *layer,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 {
                    uint8: filter.weight,
                },
            },
            numFilterConditions: filter.conditions.len() as u32,
            filterCondition: filter.conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: if filter.permit {
                    FWP_ACTION_PERMIT
                } else {
                    FWP_ACTION_BLOCK
                },
                ..Default::default()
            },
            ..Default::default()
        };
        // SAFETY: the engine is open, and everything the filter points to outlives the call.
        check(unsafe { FwpmFilterAdd0(self.0, &description, ptr::null_mut(), ptr::null_mut()) })
            .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", filter.name)))
    }
}
