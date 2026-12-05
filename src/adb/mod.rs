//! Setting up a phone over Wireless debugging, with no Google `adb` program involved: this
//! server pairs with the phone itself (`pair`, a port of AOSP's adb pairing protocol on top of
//! `spake2`), finds it on the home network (`discover`, mDNS) and then drives it with the
//! `adb_client` crate using its own key (`key`). See `handlers::phone_setup` for the steps.

pub mod discover;
pub mod key;
pub mod pair;
mod spake2;
