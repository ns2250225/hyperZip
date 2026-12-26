//! Exact Windows Installer layout reconstruction from File / Directory / Component tables.

mod extract;
mod features;
mod layout;
mod list;
#[cfg(windows)]
mod native_fdi;
#[cfg(windows)]
mod native_msi;
mod read;
mod tables;
mod transform;

pub use extract::{try_extract_msi, try_extract_msp_payload};
pub use list::try_list_msi;
pub use read::try_read_msi_entry_bytes;
pub(crate) use transform::{is_msp_path, list_msp, try_read_msp_entry_bytes};

#[cfg(test)]
mod tests;
