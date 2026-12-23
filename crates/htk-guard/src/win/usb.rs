//! Pen drives and USB disks. Keyboards, mice and printers are not touched.

use super::{reg, wide};
use std::io;
use std::ptr::null_mut;
use windows_sys::Win32::Devices::DeviceAndDriverInstallation::{
    CM_Get_Device_ID_ListW, CM_Get_Device_ID_List_SizeW, CM_Locate_DevNodeW,
    CM_Query_And_Remove_SubTreeW, CM_GETIDLIST_FILTER_PRESENT, CM_GETIDLIST_FILTER_SERVICE,
    CM_LOCATE_DEVNODE_NORMAL, CM_REMOVE_NO_RESTART, CR_NO_SUCH_VALUE, CR_SUCCESS,
};

/// The Windows drivers for USB storage: older and newer (UASP) devices.
const DRIVERS: [&str; 2] = ["USBSTOR", "UASPStor"];
const DISABLED: u32 = 4;

fn key(driver: &str) -> String {
    format!(r"SYSTEM\CurrentControlSet\Services\{driver}")
}

/// Turn the drivers off, remembering how they were set, or put them back.
pub fn set_blocked(blocked: bool) -> io::Result<()> {
    for d in DRIVERS {
        let Some(now) = reg::get_number(&key(d), "Start")? else { continue };
        let saved_as = format!("{d} Start");
        if blocked && now != DISABLED {
            reg::set_number(reg::GUARD, &saved_as, now)?;
            reg::set_number(&key(d), "Start", DISABLED)?;
        } else if !blocked {
            // Without a saved value Guard never changed it.
            if let Some(before) = reg::get_number(reg::GUARD, &saved_as)? {
                reg::set_number(&key(d), "Start", before)?;
                reg::delete(reg::GUARD, &saved_as)?;
            }
        }
    }
    if blocked {
        // A drive that is already plugged in would keep working.
        for d in DRIVERS {
            for id in present_devices(d)? {
                remove(&id)?;
            }
        }
    }
    Ok(())
}

fn present_devices(driver: &str) -> io::Result<Vec<String>> {
    let filter = wide(driver);
    let flags = CM_GETIDLIST_FILTER_SERVICE | CM_GETIDLIST_FILTER_PRESENT;
    let mut n = 0;
    // SAFETY: the list is written into a buffer of the size Windows asked for.
    let buf = unsafe {
        match CM_Get_Device_ID_List_SizeW(&mut n, filter.as_ptr(), flags) {
            CR_SUCCESS => {}
            CR_NO_SUCH_VALUE => return Ok(vec![]), // the driver has never been used
            e => return Err(io::Error::other(format!("device list: error {e}"))),
        }
        let mut b = vec![0u16; n as usize + 1];
        match CM_Get_Device_ID_ListW(filter.as_ptr(), b.as_mut_ptr(), n, flags) {
            CR_SUCCESS => b,
            CR_NO_SUCH_VALUE => return Ok(vec![]),
            e => return Err(io::Error::other(format!("device list: error {e}"))),
        }
    };
    let ids = buf.split(|c| *c == 0).filter(|s| !s.is_empty());
    Ok(ids.map(String::from_utf16_lossy).collect())
}

fn remove(id: &str) -> io::Result<()> {
    let mut node = 0;
    // SAFETY: the id ends with NUL; unused outputs are null.
    let rc = unsafe {
        if CM_Locate_DevNodeW(&mut node, wide(id).as_ptr(), CM_LOCATE_DEVNODE_NORMAL) != CR_SUCCESS
        {
            return Ok(()); // unplugged meanwhile
        }
        CM_Query_And_Remove_SubTreeW(node, null_mut(), null_mut(), 0, CM_REMOVE_NO_RESTART)
    };
    match rc {
        CR_SUCCESS => Ok(()),
        _ => Err(io::Error::other(format!("a USB drive is still in use (error {rc})"))),
    }
}
